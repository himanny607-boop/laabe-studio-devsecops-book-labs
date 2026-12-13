#!/usr/bin/env python3
"""
Book283 Companion Lab -- Module 2: Stripe Webhook HMAC Verifier, Idempotency Store,
Out-of-Order Subscription State Machine & Double-Entry Integer-Cent Ledger.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any


def build_stripe_signature_header(raw_payload: bytes, secret: str, timestamp: int) -> str:
    """Build a valid Stripe-Signature header (t=<ts>,v1=<hmac_sha256_hex>)."""
    signed = f"{timestamp}.".encode("utf-8") + raw_payload
    sig = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={sig}"


def verify_stripe_webhook_signature(
    raw_payload: bytes,
    sig_header: str,
    secret: str,
    *,
    now_ts: int,
    tolerance_seconds: int = 300,
) -> dict[str, Any]:
    """Verify Stripe-Signature HMAC-SHA256 over raw bytes with replay-window and constant-time compare."""
    if not sig_header or not secret:
        return {"verified": False, "reason": "missing_header_or_secret"}
    if tolerance_seconds <= 0 or tolerance_seconds > 300:
        return {"verified": False, "reason": "invalid_tolerance_window"}

    ts_val: int | None = None
    v1_sigs: list[str] = []
    for part in sig_header.split(","):
        if "=" not in part:
            continue
        k, v = part.strip().split("=", 1)
        if k == "t" and v.isdigit():
            ts_val = int(v)
        elif k == "v1" and v:
            v1_sigs.append(v)

    if ts_val is None or not v1_sigs:
        return {"verified": False, "reason": "malformed_signature_header"}

    skew = abs(now_ts - ts_val)
    if skew > tolerance_seconds:
        return {"verified": False, "reason": "timestamp_outside_tolerance", "skew_seconds": skew}

    signed = f"{ts_val}.".encode("utf-8") + raw_payload
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    matched = any(hmac.compare_digest(expected, cand) for cand in v1_sigs)
    if not matched:
        return {"verified": False, "reason": "signature_mismatch"}
    return {"verified": True, "reason": "ok", "timestamp": ts_val, "skew_seconds": skew}


def canonical_payload_digest(payload: dict[str, Any]) -> str:
    """Return deterministic SHA-256 hex digest of a canonical JSON billing mutation payload."""
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class IdempotencyKeyStore:
    """Deterministic idempotency store detecting duplicate retries vs payload-mismatch 422 conflicts."""

    def __init__(self, ttl_seconds: int = 86400) -> None:
        self.ttl_seconds = ttl_seconds
        self._records: dict[str, dict[str, Any]] = {}

    def execute(
        self,
        key: str,
        payload: dict[str, Any],
        now_ts: int,
        handler_fn: Any,
    ) -> dict[str, Any]:
        if not key or len(key) < 8:
            return {"status_code": 400, "replayed": False, "error": "invalid_idempotency_key"}

        digest = canonical_payload_digest(payload)
        existing = self._records.get(key)
        if existing is not None:
            if now_ts - existing["created_ts"] <= self.ttl_seconds:
                if not hmac.compare_digest(existing["payload_digest"], digest):
                    return {
                        "status_code": 422,
                        "replayed": False,
                        "error": "idempotency_payload_mismatch",
                    }
                return {
                    "status_code": existing["status_code"],
                    "replayed": True,
                    "response": existing["response"],
                }

        response = handler_fn(payload)
        self._records[key] = {
            "payload_digest": digest,
            "created_ts": now_ts,
            "status_code": 200,
            "response": response,
        }
        return {"status_code": 200, "replayed": False, "response": response}


class WebhookEventDeduplicator:
    """Exactly-once Stripe event.id deduplication registry."""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}

    def claim(self, event_id: str, received_ts: int) -> bool:
        if not event_id or not event_id.startswith("evt_"):
            raise ValueError(f"Invalid Stripe event_id: {event_id}")
        if event_id in self._seen:
            return False
        self._seen[event_id] = received_ts
        return True

    def count(self) -> int:
        return len(self._seen)


VALID_SUBSCRIPTION_STATUSES = {
    "incomplete",
    "trialing",
    "active",
    "past_due",
    "unpaid",
    "canceled",
    "paused",
}

ENTITLED_STATUSES = {"trialing", "active"}


@dataclass
class SubscriptionRecord:
    subscription_id: str
    customer_id: str
    status: str = "incomplete"
    last_event_ts: int = 0
    grace_until_ts: int = 0
    plan_id: str = "starter"
    seat_count: int = 1
    history: list[tuple[int, str, str]] = field(default_factory=list)


class SubscriptionStateMachine:
    """Monotonic subscription state machine blocking stale out-of-order webhooks and enforcing grace windows."""

    def __init__(self, grace_period_days: int = 7) -> None:
        self.grace_period_seconds = grace_period_days * 86400
        self._subs: dict[str, SubscriptionRecord] = {}

    def apply_event(
        self,
        *,
        subscription_id: str,
        customer_id: str,
        new_status: str,
        event_created_ts: int,
        event_id: str,
        plan_id: str | None = None,
        seat_count: int | None = None,
    ) -> dict[str, Any]:
        if new_status not in VALID_SUBSCRIPTION_STATUSES:
            raise ValueError(f"Unknown subscription status: {new_status}")

        rec = self._subs.get(subscription_id)
        if rec is None:
            rec = SubscriptionRecord(subscription_id=subscription_id, customer_id=customer_id)
            self._subs[subscription_id] = rec

        if event_created_ts < rec.last_event_ts:
            return {
                "applied": False,
                "reason": "stale_out_of_order_event",
                "current_status": rec.status,
                "last_event_ts": rec.last_event_ts,
            }

        prev = rec.status
        rec.status = new_status
        rec.last_event_ts = event_created_ts
        if plan_id is not None:
            rec.plan_id = plan_id
        if seat_count is not None:
            rec.seat_count = max(1, seat_count)
        if new_status == "past_due":
            rec.grace_until_ts = event_created_ts + self.grace_period_seconds
        elif new_status in ("active", "trialing"):
            rec.grace_until_ts = 0
        elif new_status in ("canceled", "unpaid"):
            rec.grace_until_ts = 0

        rec.history.append((event_created_ts, event_id, new_status))
        return {
            "applied": True,
            "previous_status": prev,
            "current_status": rec.status,
            "grace_until_ts": rec.grace_until_ts,
        }

    def has_entitlement(self, subscription_id: str, now_ts: int) -> bool:
        rec = self._subs.get(subscription_id)
        if rec is None:
            return False
        if rec.status in ENTITLED_STATUSES:
            return True
        if rec.status == "past_due" and now_ts <= rec.grace_until_ts:
            return True
        return False


@dataclass(frozen=True)
class LedgerLine:
    account: str
    direction: str  # "DEBIT" or "CREDIT"
    amount_minor: int
    currency: str


class DoubleEntryBillingLedger:
    """Zero-float integer minor-unit double-entry ledger with HMAC-SHA256 chained audit trail."""

    def __init__(self, audit_secret: str = "ledger-audit-key") -> None:
        self._secret = audit_secret
        self._journals: list[dict[str, Any]] = []
        self._last_hash = "0" * 64

    def post_journal(
        self,
        *,
        journal_id: str,
        reference_id: str,
        lines: list[LedgerLine],
        memo: str = "",
    ) -> dict[str, Any]:
        if len(lines) < 2:
            raise ValueError("Double-entry journal requires at least 2 lines")
        currencies = {ln.currency.upper() for ln in lines}
        if len(currencies) != 1:
            raise ValueError(f"Mixed currencies in single journal: {currencies}")

        debits = 0
        credits = 0
        for ln in lines:
            if not isinstance(ln.amount_minor, int) or isinstance(ln.amount_minor, bool) or ln.amount_minor <= 0:
                raise ValueError(f"Amount must be positive integer minor units, got {ln.amount_minor!r}")
            if ln.direction == "DEBIT":
                debits += ln.amount_minor
            elif ln.direction == "CREDIT":
                credits += ln.amount_minor
            else:
                raise ValueError(f"Invalid direction: {ln.direction}")

        if debits != credits:
            raise ValueError(f"Unbalanced journal {journal_id}: debits={debits} != credits={credits}")

        payload = {
            "journal_id": journal_id,
            "reference_id": reference_id,
            "memo": memo,
            "prev_hash": self._last_hash,
            "lines": [
                {"account": l.account, "direction": l.direction, "amount_minor": l.amount_minor, "currency": l.currency.upper()}
                for l in lines
            ],
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hmac.new(self._secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        record = {**payload, "entry_hash": entry_hash}
        self._journals.append(record)
        self._last_hash = entry_hash
        return record

    def account_balance(self, account: str) -> int:
        """Return net (DEBIT - CREDIT) minor-unit balance for an account."""
        total = 0
        for j in self._journals:
            for ln in j["lines"]:
                if ln["account"] == account:
                    total += ln["amount_minor"] if ln["direction"] == "DEBIT" else -ln["amount_minor"]
        return total

    def verify_audit_chain(self) -> bool:
        prev = "0" * 64
        for j in self._journals:
            if j["prev_hash"] != prev:
                return False
            body = {k: v for k, v in j.items() if k != "entry_hash"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected = hmac.new(self._secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, j["entry_hash"]):
                return False
            prev = expected
        return True
