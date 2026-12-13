#!/usr/bin/env python3
"""
Book260 — 2027 Stripe Subscription Billing, Dunning & Churn Engineering
Module 2: HMAC-SHA256 Webhook Verifier, Idempotent Event Ledger, Subscription State Machine & Exact-Cent Proration Engine
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any


class WebhookVerificationError(ValueError):
    pass


def build_stripe_signature_header(raw_payload: bytes, signing_secret: str, timestamp: int) -> str:
    """Generate a Stripe-compatible `t=<ts>,v1=<hex>` signature header for testing/signing."""
    signed_bytes = f"{timestamp}.".encode("utf-8") + raw_payload
    digest = hmac.new(signing_secret.encode("utf-8"), signed_bytes, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def verify_stripe_signature(
    raw_payload: bytes,
    sig_header: str,
    signing_secrets: str | list[str],
    *,
    now_ts: int,
    tolerance_seconds: int = 300,
) -> dict[str, Any]:
    """
    Verify Stripe-Signature header over exact raw bytes with constant-time HMAC-SHA256
    and replay-window enforcement (supporting rolling webhook secrets).
    """
    if not isinstance(raw_payload, (bytes, bytearray)):
        raise WebhookVerificationError("raw_payload must be raw bytes before JSON parsing")
    if tolerance_seconds <= 0 or tolerance_seconds > 300:
        raise WebhookVerificationError("tolerance_seconds must be within 1..300 seconds")
    if not sig_header or "t=" not in sig_header or "v1=" not in sig_header:
        raise WebhookVerificationError("Malformed Stripe-Signature header")

    ts_val: int | None = None
    v1_sigs: list[str] = []
    for part in sig_header.split(","):
        k, _, v = part.strip().partition("=")
        if k == "t":
            try:
                ts_val = int(v)
            except ValueError as exc:
                raise WebhookVerificationError("Invalid timestamp in Stripe-Signature") from exc
        elif k == "v1" and v:
            v1_sigs.append(v)

    if ts_val is None or not v1_sigs:
        raise WebhookVerificationError("Missing t or v1 fields in Stripe-Signature")
    if abs(now_ts - ts_val) > tolerance_seconds:
        raise WebhookVerificationError(f"Webhook timestamp drift {abs(now_ts - ts_val)}s exceeds {tolerance_seconds}s")

    secrets = [signing_secrets] if isinstance(signing_secrets, str) else list(signing_secrets)
    signed_bytes = f"{ts_val}.".encode("utf-8") + bytes(raw_payload)
    matched = False
    for sec in secrets:
        expected = hmac.new(sec.encode("utf-8"), signed_bytes, hashlib.sha256).hexdigest()
        for candidate in v1_sigs:
            if hmac.compare_digest(expected, candidate):
                matched = True
                break
        if matched:
            break
    if not matched:
        raise WebhookVerificationError("Stripe webhook HMAC-SHA256 signature verification failed")

    return json.loads(raw_payload.decode("utf-8"))


VALID_TRANSITIONS: dict[str, set[str]] = {
    "incomplete": {"active", "trialing", "incomplete_expired", "canceled"},
    "trialing": {"active", "past_due", "canceled", "paused"},
    "active": {"active", "past_due", "paused", "canceled"},
    "past_due": {"active", "unpaid", "canceled"},
    "paused": {"active", "canceled"},
    "unpaid": {"active", "canceled"},
    "incomplete_expired": set(),
    "canceled": set(),
}


@dataclass
class SubscriptionRecord:
    subscription_id: str
    customer_id: str
    plan_id: str
    unit_price_cents: int
    seats: int
    status: str = "incomplete"
    last_event_created: int = 0
    history: list[str] = field(default_factory=list)


class IdempotentSubscriptionEngine:
    """
    Guarantees exactly-once webhook processing, out-of-order protection,
    and strict subscription state-machine transitions.
    """

    def __init__(self) -> None:
        self.processed_events: set[str] = set()
        self.subscriptions: dict[str, SubscriptionRecord] = {}
        self.duplicate_count: int = 0
        self.stale_ignored_count: int = 0

    def register_subscription(self, rec: SubscriptionRecord) -> None:
        self.subscriptions[rec.subscription_id] = rec

    def apply_event(self, event: dict[str, Any]) -> dict[str, Any]:
        evt_id = str(event.get("id", "")).strip()
        evt_type = str(event.get("type", "")).strip()
        created = int(event.get("created", 0))
        data = event.get("data", {})
        sub_id = str(data.get("subscription_id", "")).strip()

        if not evt_id or not evt_type or not sub_id:
            raise ValueError("Webhook event missing required id, type, or data.subscription_id")

        if evt_id in self.processed_events:
            self.duplicate_count += 1
            return {"status": "DUPLICATE_IGNORED", "event_id": evt_id}

        rec = self.subscriptions.get(sub_id)
        if rec is None:
            raise KeyError(f"Unknown subscription_id: {sub_id}")

        # Out-of-order stale event protection
        if created < rec.last_event_created:
            self.processed_events.add(evt_id)
            self.stale_ignored_count += 1
            return {"status": "STALE_EVENT_IGNORED", "event_id": evt_id, "current_state": rec.status}

        target_state_map = {
            "invoice.paid": "active",
            "invoice.payment_failed": "past_due",
            "customer.subscription.trial_will_end": rec.status,
            "customer.subscription.paused": "paused",
            "customer.subscription.resumed": "active",
            "customer.subscription.deleted": "canceled",
            "customer.subscription.unpaid": "unpaid",
            "customer.subscription.updated": str(data.get("new_status", rec.status)),
        }
        if evt_type not in target_state_map:
            self.processed_events.add(evt_id)
            return {"status": "UNHANDLED_ACK", "event_id": evt_id}

        next_status = target_state_map[evt_type]
        if next_status != rec.status and next_status not in VALID_TRANSITIONS.get(rec.status, set()):
            raise ValueError(f"Illegal subscription transition {rec.status} -> {next_status} via {evt_type}")

        prev_status = rec.status
        rec.status = next_status
        rec.last_event_created = created
        if "plan_id" in data:
            rec.plan_id = str(data["plan_id"])
        if "unit_price_cents" in data:
            rec.unit_price_cents = int(data["unit_price_cents"])
        if "seats" in data:
            rec.seats = int(data["seats"])
        rec.history.append(f"{evt_id}:{evt_type}:{prev_status}->{next_status}")
        self.processed_events.add(evt_id)
        return {
            "status": "APPLIED",
            "event_id": evt_id,
            "previous_state": prev_status,
            "new_state": next_status,
        }


@dataclass(frozen=True)
class ProrationResult:
    unused_credit_cents: int
    new_charge_cents: int
    net_subtotal_cents: int
    tax_cents: int
    net_invoice_cents: int
    credit_balance_delta_cents: int


def calculate_exact_cent_proration(
    *,
    old_unit_cents: int,
    old_seats: int,
    new_unit_cents: int,
    new_seats: int,
    period_start_ts: int,
    period_end_ts: int,
    change_ts: int,
    tax_bps: int = 0,
) -> ProrationResult:
    """
    Deterministic integer-cents exact-second proration with zero floating-point drift.
    Uses half-up integer rounding: (numerator * 2 + denom) // (2 * denom).
    """
    if period_end_ts <= period_start_ts:
        raise ValueError("period_end_ts must be strictly greater than period_start_ts")
    if change_ts < period_start_ts or change_ts > period_end_ts:
        raise ValueError("change_ts must fall within [period_start_ts, period_end_ts]")
    if old_unit_cents < 0 or new_unit_cents < 0 or old_seats < 0 or new_seats < 0:
        raise ValueError("Prices and seats must be non-negative integers")
    if tax_bps < 0 or tax_bps > 5000:
        raise ValueError("tax_bps must be within 0..5000 (0%..50%)")

    total_secs = period_end_ts - period_start_ts
    remaining_secs = period_end_ts - change_ts

    old_total = old_unit_cents * old_seats
    new_total = new_unit_cents * new_seats

    unused_credit = (old_total * remaining_secs * 2 + total_secs) // (2 * total_secs)
    new_charge = (new_total * remaining_secs * 2 + total_secs) // (2 * total_secs)
    net_subtotal = new_charge - unused_credit

    if net_subtotal >= 0:
        tax_cents = (net_subtotal * tax_bps * 2 + 10000) // (2 * 10000)
        net_invoice = net_subtotal + tax_cents
        credit_delta = 0
    else:
        # Downgrade generates customer credit balance (negative subtotal)
        abs_sub = abs(net_subtotal)
        tax_refund = (abs_sub * tax_bps * 2 + 10000) // (2 * 10000)
        tax_cents = -tax_refund
        net_invoice = 0
        credit_delta = abs_sub + tax_refund

    return ProrationResult(
        unused_credit_cents=unused_credit,
        new_charge_cents=new_charge,
        net_subtotal_cents=net_subtotal,
        tax_cents=tax_cents,
        net_invoice_cents=net_invoice,
        credit_balance_delta_cents=credit_delta,
    )
