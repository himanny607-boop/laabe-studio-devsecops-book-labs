#!/usr/bin/env python3
"""
Book308 (Lab #107): Idempotent Webhook Consumer, Replay Guard, Out-of-Order Version Gate,
Deterministic Integer Proration Calculator & Subscription/Dunning State Machine.
Zero-dependency Python 3.11+ implementation using exact integer minor units (cents).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_EVEN, ROUND_HALF_UP
from typing import Any


def sign_webhook_payload(secret: bytes, timestamp: int, raw_body: bytes) -> str:
    signed_input = f"{timestamp}.".encode("utf-8") + raw_body
    sig = hmac.new(secret, signed_input, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={sig}"


def verify_webhook_signature(
    *,
    secret: bytes,
    header: str,
    raw_body: bytes,
    now_ts: int,
    tolerance_seconds: int = 300,
) -> dict[str, Any]:
    parts: dict[str, list[str]] = {}
    for seg in header.split(","):
        if "=" not in seg:
            continue
        k, v = seg.split("=", 1)
        parts.setdefault(k.strip(), []).append(v.strip())

    if "t" not in parts or "v1" not in parts:
        return {"valid": False, "reason": "malformed_signature_header"}
    try:
        ts = int(parts["t"][0])
    except ValueError:
        return {"valid": False, "reason": "invalid_timestamp"}

    drift = abs(now_ts - ts)
    if drift > tolerance_seconds:
        return {"valid": False, "reason": "timestamp_outside_tolerance", "drift_seconds": drift}

    signed_input = f"{ts}.".encode("utf-8") + raw_body
    expected = hmac.new(secret, signed_input, hashlib.sha256).hexdigest()
    matched = any(hmac.compare_digest(expected, cand) for cand in parts["v1"])
    if not matched:
        return {"valid": False, "reason": "hmac_mismatch"}
    return {"valid": True, "timestamp": ts, "drift_seconds": drift}


@dataclass
class IdempotencyRecord:
    key: str
    request_hash: str
    status_code: int
    response_body: dict[str, Any]
    created_at: int
    expires_at: int


class IdempotentWebhookProcessor:
    """Durable idempotency store + monotonic event version guard + DLQ routing."""

    def __init__(self, secret: bytes, replay_window_seconds: int = 300, idempotency_ttl_seconds: int = 259200) -> None:
        self._secret = secret
        self.replay_window_seconds = replay_window_seconds
        self.idempotency_ttl_seconds = idempotency_ttl_seconds
        self._store: dict[str, IdempotencyRecord] = {}
        self._entity_versions: dict[str, int] = {}
        self._dlq: list[dict[str, Any]] = []

    def purge_expired(self, now_ts: int) -> int:
        expired = [k for k, rec in self._store.items() if rec.expires_at <= now_ts]
        for k in expired:
            del self._store[k]
        return len(expired)

    def dlq_entries(self) -> list[dict[str, Any]]:
        return list(self._dlq)

    def process_webhook(
        self,
        *,
        signature_header: str,
        raw_body: bytes,
        now_ts: int,
        handler_fn: Any = None,
    ) -> dict[str, Any]:
        ver = verify_webhook_signature(
            secret=self._secret,
            header=signature_header,
            raw_body=raw_body,
            now_ts=now_ts,
            tolerance_seconds=self.replay_window_seconds,
        )
        if not ver["valid"]:
            return {"status": "REJECTED", "http_code": 401, "reason": ver["reason"]}

        try:
            event = json.loads(raw_body.decode("utf-8"))
        except Exception:
            return {"status": "REJECTED", "http_code": 400, "reason": "invalid_json"}

        event_id = str(event.get("id", "")).strip()
        entity_id = str(event.get("entity_id", "")).strip()
        event_version = int(event.get("version", 0))
        if not event_id or not entity_id or event_version <= 0:
            return {"status": "REJECTED", "http_code": 400, "reason": "missing_event_metadata"}

        req_hash = hashlib.sha256(raw_body).hexdigest()
        existing = self._store.get(event_id)
        if existing is not None and existing.expires_at > now_ts:
            if existing.request_hash != req_hash:
                return {"status": "CONFLICT", "http_code": 409, "reason": "idempotency_payload_mismatch"}
            return {
                "status": "DUPLICATE_REPLAYED",
                "http_code": existing.status_code,
                "cached_response": existing.response_body,
            }

        last_ver = self._entity_versions.get(entity_id, 0)
        if event_version <= last_ver:
            resp = {"ignored": True, "reason": "stale_out_of_order_event", "last_version": last_ver, "received_version": event_version}
            self._store[event_id] = IdempotencyRecord(
                key=event_id,
                request_hash=req_hash,
                status_code=200,
                response_body=resp,
                created_at=now_ts,
                expires_at=now_ts + self.idempotency_ttl_seconds,
            )
            return {"status": "IGNORED_STALE", "http_code": 200, "response": resp}

        try:
            result = handler_fn(event) if handler_fn is not None else {"applied": True, "event_id": event_id, "version": event_version}
        except Exception as exc:
            self._dlq.append({"event_id": event_id, "entity_id": entity_id, "error": str(exc), "timestamp": now_ts})
            return {"status": "ROUTED_TO_DLQ", "http_code": 500, "reason": str(exc)}

        self._entity_versions[entity_id] = event_version
        self._store[event_id] = IdempotencyRecord(
            key=event_id,
            request_hash=req_hash,
            status_code=200,
            response_body=result,
            created_at=now_ts,
            expires_at=now_ts + self.idempotency_ttl_seconds,
        )
        return {"status": "PROCESSED", "http_code": 200, "response": result}


def calculate_proration_cents(
    *,
    old_plan_cents: int,
    new_plan_cents: int,
    total_period_seconds: int,
    remaining_seconds: int,
    rounding_mode: str = "half_even",
) -> dict[str, int]:
    """Deterministic integer-cent proration calculation with zero floating-point drift."""
    if total_period_seconds <= 0:
        raise ValueError("total_period_seconds must be > 0")
    if remaining_seconds < 0 or remaining_seconds > total_period_seconds:
        raise ValueError("remaining_seconds out of bounds")
    if old_plan_cents < 0 or new_plan_cents < 0:
        raise ValueError("plan amounts must be non-negative")

    rnd = ROUND_HALF_EVEN if rounding_mode == "half_even" else ROUND_HALF_UP
    ratio = Decimal(remaining_seconds) / Decimal(total_period_seconds)
    unused_credit = int((Decimal(old_plan_cents) * ratio).quantize(Decimal("1"), rounding=rnd))
    new_charge = int((Decimal(new_plan_cents) * ratio).quantize(Decimal("1"), rounding=rnd))
    net_due = new_charge - unused_credit
    return {
        "unused_credit_cents": unused_credit,
        "new_plan_charge_cents": new_charge,
        "net_proration_cents": net_due,
    }


ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "TRIAL": {"ACTIVE", "CANCELED"},
    "ACTIVE": {"PAST_DUE", "CANCELED"},
    "PAST_DUE": {"ACTIVE", "UNPAID", "CANCELED"},
    "UNPAID": {"ACTIVE", "CANCELED"},
    "CANCELED": set(),
}


class SubscriptionDunningMachine:
    """Finite-state subscription and dunning retry engine."""

    RETRY_BACKOFF_DAYS = (1, 3, 5, 7)

    def __init__(self, sub_id: str, initial_state: str = "TRIAL", max_retries: int = 4) -> None:
        if initial_state not in ALLOWED_TRANSITIONS:
            raise ValueError(f"Unknown state: {initial_state}")
        self.sub_id = sub_id
        self.state = initial_state
        self.max_retries = max_retries
        self.failed_attempts = 0
        self.history: list[tuple[str, str, str]] = []

    def transition(self, target_state: str, reason: str) -> dict[str, Any]:
        if target_state not in ALLOWED_TRANSITIONS.get(self.state, set()):
            return {"allowed": False, "state": self.state, "reason": f"illegal_transition:{self.state}->{target_state}"}
        prev = self.state
        self.state = target_state
        if target_state == "ACTIVE":
            self.failed_attempts = 0
        self.history.append((prev, target_state, reason))
        return {"allowed": True, "prev": prev, "state": self.state, "reason": reason}

    def record_payment_failure(self, now_ts: int) -> dict[str, Any]:
        if self.state == "CANCELED":
            return {"action": "NOOP", "state": "CANCELED"}
        self.failed_attempts += 1
        if self.state == "ACTIVE":
            self.transition("PAST_DUE", "renewal_payment_failed")
        if self.failed_attempts >= self.max_retries:
            if self.state == "PAST_DUE":
                self.transition("UNPAID", "dunning_exhausted")
            return {"action": "SUSPEND_ENTITLEMENTS", "state": self.state, "attempts": self.failed_attempts, "next_retry_ts": None}
        delay_days = self.RETRY_BACKOFF_DAYS[min(self.failed_attempts - 1, len(self.RETRY_BACKOFF_DAYS) - 1)]
        return {
            "action": "SCHEDULE_RETRY",
            "state": self.state,
            "attempts": self.failed_attempts,
            "next_retry_ts": now_ts + delay_days * 86400,
        }
