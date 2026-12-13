#!/usr/bin/env python3
"""
Book260 — 2027 Stripe Subscription Billing, Dunning & Churn Engineering
Module 3: Smart Dunning Decline-Code Router, Cancel-Flow Deflection & Integer-Cents SaaS MRR/NRR Ledger
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

HARD_DECLINE_CODES = {
    "fraudulent",
    "stolen_card",
    "lost_card",
    "pickup_card",
    "restricted_card",
    "currency_not_supported",
    "invalid_account",
}

SCA_CODES = {"authentication_required"}

CARD_UPDATE_CODES = {"expired_card", "incorrect_number", "incorrect_cvc", "invalid_expiry_year", "invalid_expiry_month"}

SOFT_RETRY_CODES = {
    "insufficient_funds",
    "card_velocity_limit",
    "processing_error",
    "try_again_later",
    "issuer_not_available",
    "do_not_honor",
    "generic_decline",
}


@dataclass(frozen=True)
class DunningPlan:
    decline_code: str
    category: str  # HARD_STOP | SCA_ACTION_REQUIRED | CARD_UPDATE_NEEDED | SMART_RETRY
    should_retry: bool
    retry_day_offsets: tuple[int, ...]
    grace_period_days: int
    customer_action: str
    payday_aligned: bool


def build_dunning_plan(
    decline_code: str,
    *,
    attempt_number: int = 1,
    invoice_day_of_month: int = 10,
    max_retries: int = 4,
) -> DunningPlan:
    """Route Stripe decline codes into compliant retry schedules without harming card-network auth rates."""
    code = decline_code.strip().lower()
    if attempt_number < 1:
        raise ValueError("attempt_number must be >= 1")
    if invoice_day_of_month < 1 or invoice_day_of_month > 31:
        raise ValueError("invoice_day_of_month must be 1..31")

    if code in HARD_DECLINE_CODES:
        return DunningPlan(
            decline_code=code,
            category="HARD_STOP",
            should_retry=False,
            retry_day_offsets=(),
            grace_period_days=0,
            customer_action="DO_NOT_RETRY_REQUIRE_NEW_PAYMENT_METHOD",
            payday_aligned=False,
        )

    if code in SCA_CODES:
        return DunningPlan(
            decline_code=code,
            category="SCA_ACTION_REQUIRED",
            should_retry=False,
            retry_day_offsets=(),
            grace_period_days=10,
            customer_action="EMAIL_HOSTED_INVOICE_3DS2_AUTH_LINK",
            payday_aligned=False,
        )

    if code in CARD_UPDATE_CODES:
        return DunningPlan(
            decline_code=code,
            category="CARD_UPDATE_NEEDED",
            should_retry=False,
            retry_day_offsets=(),
            grace_period_days=14,
            customer_action="TRIGGER_IN_APP_BANNER_AND_HOSTED_CARD_PORTAL",
            payday_aligned=False,
        )

    if attempt_number > max_retries:
        return DunningPlan(
            decline_code=code,
            category="MAX_RETRIES_EXHAUSTED",
            should_retry=False,
            retry_day_offsets=(),
            grace_period_days=0,
            customer_action="MARK_UNPAID_AND_DOWNGRADE_TO_READONLY",
            payday_aligned=False,
        )

    # Smart Retry with payday alignment (1st and 15th liquidity spikes) for insufficient_funds
    if code == "insufficient_funds":
        # Compute offset toward next 1st or 15th if close (within 5 days)
        if 10 <= invoice_day_of_month <= 14:
            first_offset = 15 - invoice_day_of_month
            offsets = (first_offset, first_offset + 3, first_offset + 7, first_offset + 12)
            payday = True
        elif 26 <= invoice_day_of_month <= 30:
            first_offset = 31 - invoice_day_of_month + 1
            offsets = (first_offset, first_offset + 3, first_offset + 7, first_offset + 11)
            payday = True
        else:
            offsets = (2, 5, 9, 13)
            payday = False
        return DunningPlan(
            decline_code=code,
            category="SMART_RETRY",
            should_retry=True,
            retry_day_offsets=offsets[:max_retries],
            grace_period_days=14,
            customer_action="SMART_RETRY_PLUS_GENTLE_EMAIL_REMINDER",
            payday_aligned=payday,
        )

    # Standard soft declines (processing_error, velocity, generic)
    base_offsets = (1, 3, 7, 12)
    return DunningPlan(
        decline_code=code,
        category="SMART_RETRY",
        should_retry=True,
        retry_day_offsets=base_offsets[:max_retries],
        grace_period_days=14,
        customer_action="SMART_RETRY_AND_IN_APP_PAYMENT_BANNER",
        payday_aligned=False,
    )


@dataclass(frozen=True)
class SaveOffer:
    reason: str
    offer_type: str  # DISCOUNT_COUPON | SUBSCRIPTION_PAUSE | PLAN_DOWNGRADE | CONCIERGE_ONBOARDING | NONE
    discount_pct: int
    duration_months: int
    pause_days: int
    projected_save_prob_bps: int  # basis points out of 10000
    protected_mrr_cents: int


def evaluate_cancel_deflection(
    *,
    reason: str,
    current_mrr_cents: int,
    tenure_months: int,
    previous_save_used: bool = False,
) -> SaveOffer:
    """Deterministic voluntary-churn save-offer engine preventing coupon abuse."""
    if current_mrr_cents < 0 or tenure_months < 0:
        raise ValueError("MRR and tenure must be non-negative")
    r = reason.strip().lower()
    if previous_save_used:
        return SaveOffer(r, "NONE", 0, 0, 0, 0, 0)

    if r == "too_expensive":
        disc = 30 if tenure_months >= 6 else 20
        net_mrr = (current_mrr_cents * (100 - disc)) // 100
        return SaveOffer(r, "DISCOUNT_COUPON", disc, 3, 0, 2800, net_mrr)
    if r in ("temporary_pause", "seasonal_slowdown"):
        return SaveOffer(r, "SUBSCRIPTION_PAUSE", 0, 0, 60, 3600, current_mrr_cents)
    if r == "low_usage":
        down_mrr = current_mrr_cents // 2
        return SaveOffer(r, "PLAN_DOWNGRADE", 0, 0, 0, 2400, down_mrr)
    if r == "missing_feature":
        return SaveOffer(r, "CONCIERGE_ONBOARDING", 15, 2, 0, 1800, (current_mrr_cents * 85) // 100)
    return SaveOffer(r, "NONE", 0, 0, 0, 0, 0)


@dataclass
class SaasMrrSnapshot:
    starting_mrr_cents: int
    new_mrr_cents: int = 0
    expansion_mrr_cents: int = 0
    contraction_mrr_cents: int = 0
    voluntary_churn_cents: int = 0
    involuntary_churn_cents: int = 0
    dunning_recovered_cents: int = 0

    @property
    def total_churn_cents(self) -> int:
        return self.voluntary_churn_cents + self.involuntary_churn_cents

    @property
    def ending_mrr_cents(self) -> int:
        return (
            self.starting_mrr_cents
            + self.new_mrr_cents
            + self.expansion_mrr_cents
            - self.contraction_mrr_cents
            - self.voluntary_churn_cents
            - self.involuntary_churn_cents
        )

    def metrics(self) -> dict[str, Any]:
        if self.starting_mrr_cents <= 0:
            raise ValueError("starting_mrr_cents must be > 0 for retention math")
        retained_gross = max(0, self.starting_mrr_cents - self.contraction_mrr_cents - self.total_churn_cents)
        retained_net = max(0, retained_gross + self.expansion_mrr_cents)
        grr_pct = round((retained_gross / self.starting_mrr_cents) * 100.0, 2)
        nrr_pct = round((retained_net / self.starting_mrr_cents) * 100.0, 2)
        total_failed = self.involuntary_churn_cents + self.dunning_recovered_cents
        dunning_recovery_pct = round((self.dunning_recovered_cents / total_failed) * 100.0, 2) if total_failed > 0 else 100.0
        return {
            "starting_mrr_cents": self.starting_mrr_cents,
            "ending_mrr_cents": self.ending_mrr_cents,
            "net_new_mrr_cents": self.ending_mrr_cents - self.starting_mrr_cents,
            "arr_cents": self.ending_mrr_cents * 12,
            "grr_pct": grr_pct,
            "nrr_pct": nrr_pct,
            "dunning_recovery_pct": dunning_recovery_pct,
            "involuntary_share_of_churn_pct": round(
                (self.involuntary_churn_cents / self.total_churn_cents) * 100.0, 2
            )
            if self.total_churn_cents > 0
            else 0.0,
        }


def build_asc606_deferred_schedule(annual_payment_cents: int, months: int = 12) -> list[int]:
    """
    Allocate prepaid annual subscription cents across service months under ASC 606
    so sum(schedule) == annual_payment_cents with zero penny drift.
    """
    if annual_payment_cents < 0 or months <= 0:
        raise ValueError("annual_payment_cents >= 0 and months > 0 required")
    base = annual_payment_cents // months
    rem = annual_payment_cents % months
    return [base + (1 if i < rem else 0) for i in range(months)]
