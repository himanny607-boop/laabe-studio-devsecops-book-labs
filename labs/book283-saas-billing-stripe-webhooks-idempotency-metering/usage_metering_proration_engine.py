#!/usr/bin/env python3
"""
Book283 Companion Lab -- Module 3: Usage Metering Aggregator, Zero-Decimal Currency Converter,
Graduated/Volume Tier Pricing, Deterministic Proration & Smart Dunning Engine.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_EVEN
from typing import Any

ZERO_DECIMAL_CURRENCIES = {
    "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW",
    "MGA", "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF",
}


def major_to_minor_units(amount_str: str, currency: str) -> int:
    """Convert decimal string amount to exact integer minor units respecting ISO-4217 zero-decimal currencies."""
    cur = currency.upper()
    dec = Decimal(amount_str)
    if cur in ZERO_DECIMAL_CURRENCIES:
        if dec != dec.to_integral_value():
            raise ValueError(f"Zero-decimal currency {cur} cannot have fractional minor units: {amount_str}")
        return int(dec)
    scaled = (dec * Decimal("100")).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN)
    return int(scaled)


def minor_to_major_str(amount_minor: int, currency: str) -> str:
    """Format exact integer minor units into major currency display string."""
    cur = currency.upper()
    if cur in ZERO_DECIMAL_CURRENCIES:
        return str(amount_minor)
    sign = "-" if amount_minor < 0 else ""
    abs_val = abs(amount_minor)
    return f"{sign}{abs_val // 100}.{abs_val % 100:02d}"


@dataclass(frozen=True)
class MeteringEvent:
    event_id: str
    customer_id: str
    meter_name: str
    quantity: int
    timestamp: int


class UsageMeteringAggregator:
    """Exactly-once usage metering engine supporting SUM, MAX, and LAST_DURING_PERIOD aggregation + spend caps."""

    def __init__(self, late_grace_seconds: int = 3600) -> None:
        self.late_grace_seconds = late_grace_seconds
        self._seen_ids: set[str] = set()
        self._events: list[MeteringEvent] = []

    def ingest(self, ev: MeteringEvent, period_end_ts: int | None = None) -> dict[str, Any]:
        if ev.quantity < 0:
            return {"accepted": False, "reason": "negative_quantity"}
        if ev.event_id in self._seen_ids:
            return {"accepted": False, "reason": "duplicate_event_id"}
        if period_end_ts is not None and ev.timestamp > period_end_ts + self.late_grace_seconds:
            return {"accepted": False, "reason": "outside_period_window"}
        self._seen_ids.add(ev.event_id)
        self._events.append(ev)
        return {"accepted": True, "reason": "ok"}

    def aggregate(
        self,
        *,
        customer_id: str,
        meter_name: str,
        period_start_ts: int,
        period_end_ts: int,
        mode: str = "SUM",
    ) -> int:
        matching = [
            e for e in self._events
            if e.customer_id == customer_id
            and e.meter_name == meter_name
            and period_start_ts <= e.timestamp < period_end_ts
        ]
        if not matching:
            return 0
        m = mode.upper()
        if m == "SUM":
            return sum(e.quantity for e in matching)
        if m == "MAX":
            return max(e.quantity for e in matching)
        if m == "LAST":
            matching.sort(key=lambda e: (e.timestamp, e.event_id))
            return matching[-1].quantity
        raise ValueError(f"Unsupported aggregation mode: {mode}")


def price_tiered_usage(
    units: int,
    tiers: list[tuple[int | None, int]],
    *,
    mode: str = "graduated",
    spend_cap_minor: int | None = None,
) -> dict[str, Any]:
    """
    Calculate exact minor-unit usage charge for graduated or volume tiers.
    Each tier is (up_to_inclusive_or_None, unit_price_minor).
    """
    if units < 0:
        raise ValueError("Usage units cannot be negative")
    if not tiers:
        raise ValueError("At least one pricing tier is required")

    raw_total = 0
    if mode == "graduated":
        prev_bound = 0
        remaining = units
        for up_to, unit_price in tiers:
            if remaining <= 0:
                break
            if up_to is None:
                billable = remaining
            else:
                band = max(0, up_to - prev_bound)
                billable = min(remaining, band)
                prev_bound = up_to
            raw_total += billable * unit_price
            remaining -= billable
    elif mode == "volume":
        chosen_price = tiers[-1][1]
        for up_to, unit_price in tiers:
            if up_to is None or units <= up_to:
                chosen_price = unit_price
                break
        raw_total = units * chosen_price
    else:
        raise ValueError(f"Unsupported pricing mode: {mode}")

    capped = False
    final_total = raw_total
    if spend_cap_minor is not None and raw_total > spend_cap_minor:
        final_total = spend_cap_minor
        capped = True

    return {
        "units": units,
        "mode": mode,
        "raw_total_minor": raw_total,
        "final_total_minor": final_total,
        "spend_cap_triggered": capped,
    }


def calculate_midcycle_proration(
    *,
    old_plan_minor: int,
    new_plan_minor: int,
    period_start_ts: int,
    period_end_ts: int,
    change_ts: int,
) -> dict[str, Any]:
    """Compute exact second-granularity proration credit & charge with ROUND_HALF_EVEN integer rounding."""
    if period_end_ts <= period_start_ts:
        raise ValueError("period_end_ts must exceed period_start_ts")
    if not (period_start_ts <= change_ts <= period_end_ts):
        raise ValueError("change_ts must fall within billing period")

    total_secs = Decimal(period_end_ts - period_start_ts)
    remaining_secs = Decimal(period_end_ts - change_ts)
    ratio = remaining_secs / total_secs

    unused_credit = int((Decimal(old_plan_minor) * ratio).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))
    new_charge = int((Decimal(new_plan_minor) * ratio).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))
    net_delta = new_charge - unused_credit
    return {
        "remaining_ratio": round(float(ratio), 6),
        "unused_credit_minor": unused_credit,
        "new_plan_charge_minor": new_charge,
        "net_invoice_delta_minor": net_delta,
        "direction": "upgrade_charge" if net_delta > 0 else ("downgrade_credit" if net_delta < 0 else "no_change"),
    }


HARD_DECLINE_CODES = {
    "stolen_card",
    "lost_card",
    "fraudulent",
    "do_not_honor_permanent",
    "invalid_account",
    "pickup_card",
}

DEFAULT_DUNNING_RETRY_DAYS = [1, 3, 7, 14]


def evaluate_dunning_action(
    *,
    decline_code: str,
    attempt_number: int,
    days_past_due: int,
    grace_period_days: int = 7,
) -> dict[str, Any]:
    """Classify soft vs hard declines and return deterministic retry schedule & entitlement action."""
    code = decline_code.lower().strip()
    if code in HARD_DECLINE_CODES:
        return {
            "decline_type": "hard",
            "should_retry": False,
            "next_retry_day": None,
            "action": "request_new_payment_method",
            "entitlement_active": days_past_due <= grace_period_days,
        }

    next_day = None
    for d in DEFAULT_DUNNING_RETRY_DAYS:
        if d > days_past_due:
            next_day = d
            break

    max_attempts = len(DEFAULT_DUNNING_RETRY_DAYS)
    should_retry = attempt_number < max_attempts and next_day is not None
    if not should_retry and days_past_due > grace_period_days:
        action = "suspend_to_unpaid"
    elif days_past_due <= grace_period_days:
        action = "retry_with_grace_banner"
    else:
        action = "restrict_write_access_and_retry"

    return {
        "decline_type": "soft",
        "should_retry": should_retry,
        "next_retry_day": next_day,
        "action": action,
        "entitlement_active": days_past_due <= grace_period_days,
    }


def compute_net_mrr_excluding_tax(invoices: list[dict[str, Any]]) -> dict[str, int]:
    """Aggregate Net MRR strictly excluding pass-through sales tax / VAT and subtracting refunds."""
    gross_sub = 0
    tax_collected = 0
    refunds = 0
    for inv in invoices:
        if inv.get("status") != "paid":
            continue
        gross_sub += int(inv.get("subtotal_minor", 0))
        tax_collected += int(inv.get("tax_minor", 0))
        refunds += int(inv.get("refund_minor", 0))
    net_mrr = max(0, gross_sub - refunds)
    return {
        "gross_subscription_minor": gross_sub,
        "tax_liability_minor": tax_collected,
        "refunds_minor": refunds,
        "net_mrr_minor": net_mrr,
    }
