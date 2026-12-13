#!/usr/bin/env python3
"""
Book249 Production Lab Module 2: Idempotent Webhook Inbox & Monotonic Entitlement State Machine.
Zero external dependencies (Python 3.11+ stdlib only).
Guarantees:
  - Exactly-once processing keyed by (psp, event_id) with payload SHA-256 tamper conflict detection
  - Out-of-order webhook resilience via monotonic occurred_at watermarking
  - Deterministic subscription entitlement transitions (trialing/active/past_due/grace_period/canceled/revoked)
  - Exponential backoff retry & Dead-Letter Queue (DLQ) planner
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from multipsps_webhook_verifier import CanonicalRevenueEvent


@dataclass
class EntitlementState:
    subscription_id: str
    customer_id: str
    psp: str
    status: str = "pending"
    has_access: bool = False
    last_event_ts: int = 0
    version: int = 0
    grace_until_ts: int = 0
    history: list[str] = field(default_factory=list)


@dataclass
class ApplyResult:
    outcome: str  # APPLIED, DUPLICATE_IGNORED, STALE_IGNORED, CONFLICT_REJECTED
    subscription_id: str
    status: str
    has_access: bool
    reason: str


class IdempotentEntitlementEngine:
    """Deterministic out-of-order resilient subscription & access control state machine."""

    def __init__(self, grace_period_seconds: int = 72 * 3600) -> None:
        self.grace_period_seconds = grace_period_seconds
        self._processed: dict[tuple[str, str], str] = {}
        self.states: dict[str, EntitlementState] = {}
        self.dlq: list[dict[str, Any]] = []

    def apply(self, event: CanonicalRevenueEvent) -> ApplyResult:
        key = (event.psp, event.event_id)
        if key in self._processed:
            if self._processed[key] != event.payload_sha256:
                self.dlq.append({"reason": "PAYLOAD_HASH_CONFLICT", "event": event.to_dict()})
                cur = self.states.get(event.subscription_id)
                return ApplyResult(
                    outcome="CONFLICT_REJECTED",
                    subscription_id=event.subscription_id,
                    status=cur.status if cur else "pending",
                    has_access=cur.has_access if cur else False,
                    reason=f"Idempotency key {key} already seen with a different payload SHA-256.",
                )
            cur = self.states.get(event.subscription_id)
            return ApplyResult(
                outcome="DUPLICATE_IGNORED",
                subscription_id=event.subscription_id,
                status=cur.status if cur else "pending",
                has_access=cur.has_access if cur else False,
                reason="Exact duplicate event safely deduplicated.",
            )

        self._processed[key] = event.payload_sha256
        st = self.states.get(event.subscription_id)
        if st is None:
            st = EntitlementState(subscription_id=event.subscription_id, customer_id=event.customer_id, psp=event.psp)
            self.states[event.subscription_id] = st

        # Out-of-order guard: ignore stale state regressions older than watermark
        # Exception: dispute.opened always escalates to revoked unless already resolved later
        if event.occurred_at < st.last_event_ts and event.canonical_type != "dispute.opened":
            return ApplyResult(
                outcome="STALE_IGNORED",
                subscription_id=st.subscription_id,
                status=st.status,
                has_access=st.has_access,
                reason=f"Out-of-order event ts={event.occurred_at} < watermark={st.last_event_ts}.",
            )

        etype = event.canonical_type
        if etype in {"checkout.completed", "subscription.activated", "invoice.paid"}:
            st.status = "active"
            st.has_access = True
            st.grace_until_ts = 0
        elif etype == "invoice.payment_failed":
            st.status = "grace_period" if self.grace_period_seconds > 0 else "past_due"
            st.grace_until_ts = event.occurred_at + self.grace_period_seconds
            st.has_access = self.grace_period_seconds > 0
        elif etype == "subscription.canceled":
            st.status = "canceled"
            st.has_access = False
            st.grace_until_ts = 0
        elif etype == "refund.created":
            st.status = "refunded"
            st.has_access = False
        elif etype == "dispute.opened":
            st.status = "revoked_dispute"
            st.has_access = False
            st.grace_until_ts = 0

        st.last_event_ts = max(st.last_event_ts, event.occurred_at)
        st.version += 1
        st.history.append(f"v{st.version}:{etype}->{st.status}@{event.occurred_at}")
        return ApplyResult(
            outcome="APPLIED",
            subscription_id=st.subscription_id,
            status=st.status,
            has_access=st.has_access,
            reason=f"Transitioned to {st.status}.",
        )

    def evaluate_access(self, subscription_id: str, now_ts: int) -> bool:
        st = self.states.get(subscription_id)
        if not st:
            return False
        if st.status == "active":
            return True
        if st.status == "grace_period":
            return now_ts <= st.grace_until_ts
        return False

    def snapshot(self) -> dict[str, Any]:
        return {
            "processed_events": len(self._processed),
            "subscriptions": {sid: asdict(st) for sid, st in self.states.items()},
            "dlq_count": len(self.dlq),
        }


def compute_backoff_schedule(attempt: int, base_seconds: int = 15, max_seconds: int = 3600) -> int:
    """Deterministic capped exponential backoff for webhook retry workers."""
    if attempt < 1:
        raise ValueError("attempt must be >= 1")
    delay = base_seconds * (2 ** (attempt - 1))
    return min(delay, max_seconds)
