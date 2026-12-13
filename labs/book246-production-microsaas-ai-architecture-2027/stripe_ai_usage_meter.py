"""Stripe AI Usage Metering, Webhook Verification, Atomic Credit Ledger, and Gross Margin Guard.

Zero-dependency Python 3.11+ reference implementation for Book246:
Production Micro-SaaS AI Architecture 2027.
All currency and credit math uses Decimal to eliminate floating-point drift.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, ROUND_HALF_UP
from enum import Enum
import hashlib
import hmac
import json
import threading
import time
from typing import Any


D_ZERO = Decimal("0")
D_HUNDRED = Decimal("100")
D_QUANT_USD = Decimal("0.000001")
D_QUANT_CREDIT = Decimal("0.0001")

# Stripe Billing Meter ingestion accepts events up to 35 calendar days in the past
# and up to 5 minutes in the future.
MAX_METER_PAST_AGE_SEC = 35 * 24 * 3600
MAX_METER_FUTURE_SKEW_SEC = 300


class PlanTier(str, Enum):
    """Supported hybrid Micro-SaaS subscription tiers."""

    FREE = "free"
    STARTER = "starter"
    PRO = "pro"
    SCALE = "scale"
    ENTERPRISE = "enterprise"


class SubscriptionState(str, Enum):
    """Canonical Stripe subscription lifecycle states."""

    INCOMPLETE = "incomplete"
    TRIALING = "trialing"
    ACTIVE = "active"
    PAST_DUE = "past_due"
    UNPAID = "unpaid"
    PAUSED = "paused"
    CANCELED = "canceled"


class LedgerEntryType(str, Enum):
    """Double-entry prepaid credit ledger transaction categories."""

    GRANT = "grant"
    RESERVE = "reserve"
    CAPTURE = "capture"
    RELEASE = "release"
    REFUND = "refund"
    OVERAGE_CHARGE = "overage_charge"
    EXPIRY = "expiry"


class MarginAction(str, Enum):
    """Deterministic unit-economics control actions."""

    ALLOW = "allow"
    DOWNGRADE_MODEL = "downgrade_model"
    BILL_OVERAGE = "bill_overage"
    THROTTLE_SOFT = "throttle_soft"
    BLOCK_HARD = "block_hard"


@dataclass(frozen=True)
class PlanPolicy:
    """Commercial unit-economics contract for a subscription tier."""

    tier: PlanTier
    monthly_seat_usd: Decimal
    included_credits: Decimal
    credit_unit_usd: Decimal
    overage_unit_usd: Decimal
    target_gross_margin_pct: Decimal = Decimal("75.0")
    soft_limit_ratio: Decimal = Decimal("0.85")
    hard_limit_ratio: Decimal = Decimal("1.00")
    allow_overage: bool = False
    default_model_tier: str = "standard"
    degraded_model_tier: str = "economy"

    def soft_limit_credits(self) -> Decimal:
        return (self.included_credits * self.soft_limit_ratio).quantize(
            D_QUANT_CREDIT, rounding=ROUND_HALF_UP
        )

    def hard_limit_credits(self) -> Decimal:
        return (self.included_credits * self.hard_limit_ratio).quantize(
            D_QUANT_CREDIT, rounding=ROUND_HALF_UP
        )


@dataclass(frozen=True)
class MeterEvent:
    """Normalized AI usage event destined for Stripe Billing Meters."""

    event_name: str
    identifier: str
    stripe_customer_id: str
    tenant_id: str
    value: int
    timestamp: int
    model_id: str = "standard-llm"
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    provider_cost_usd: Decimal = D_ZERO

    def canonical_payload(self) -> dict[str, Any]:
        """Build deterministic Stripe /v1/billing/meter_events payload."""
        return {
            "event_name": self.event_name,
            "identifier": self.identifier,
            "timestamp": self.timestamp,
            "payload": {
                "stripe_customer_id": self.stripe_customer_id,
                "value": str(self.value),
            },
            "metadata": {
                "tenant_id": self.tenant_id,
                "model_id": self.model_id,
                "prompt_tokens": self.prompt_tokens,
                "completion_tokens": self.completion_tokens,
                "cached_tokens": self.cached_tokens,
                "provider_cost_usd": str(self.provider_cost_usd),
            },
        }

    def payload_hash(self) -> str:
        """Compute canonical SHA-256 fingerprint for idempotency conflict checks."""
        encoded = json.dumps(
            self.canonical_payload(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class IdempotencyResult:
    """Result returned when ingesting a usage event into the meter buffer."""

    accepted: bool
    duplicate: bool
    conflict: bool
    event_hash: str
    reason: str


class StripeMeterIngestionBuffer:
    """Exactly-once usage event buffer with idempotency conflict detection.

    Enforces Stripe Billing Meter invariants before upstream HTTP dispatch:
    - Positive integer values only
    - Non-empty identifier, event_name, stripe_customer_id, and tenant_id
    - Event timestamps within [-35 days, +5 minutes]
    - Exact duplicate suppression vs conflicting payload rejection
    """

    def __init__(self, clock_fn: Any | None = None) -> None:
        self._clock = clock_fn or time.time
        self._lock = threading.RLock()
        self._seen_hashes: dict[str, str] = {}
        self._events: list[MeterEvent] = []

    def ingest(self, event: MeterEvent) -> IdempotencyResult:
        now = int(self._clock())
        if not event.identifier or len(event.identifier) > 100:
            return IdempotencyResult(False, False, False, "", "invalid_identifier")
        if not event.event_name or not event.stripe_customer_id or not event.tenant_id:
            return IdempotencyResult(False, False, False, "", "missing_required_field")
        if not isinstance(event.value, int) or event.value <= 0:
            return IdempotencyResult(False, False, False, "", "non_positive_value")
        if event.prompt_tokens < 0 or event.completion_tokens < 0 or event.cached_tokens < 0:
            return IdempotencyResult(False, False, False, "", "negative_token_count")
        if event.provider_cost_usd < D_ZERO:
            return IdempotencyResult(False, False, False, "", "negative_provider_cost")
        if event.timestamp < now - MAX_METER_PAST_AGE_SEC:
            return IdempotencyResult(False, False, False, "", "timestamp_too_old")
        if event.timestamp > now + MAX_METER_FUTURE_SKEW_SEC:
            return IdempotencyResult(False, False, False, "", "timestamp_in_future")

        digest = event.payload_hash()
        with self._lock:
            existing = self._seen_hashes.get(event.identifier)
            if existing is not None:
                if hmac.compare_digest(existing, digest):
                    return IdempotencyResult(False, True, False, digest, "duplicate_suppressed")
                return IdempotencyResult(False, False, True, digest, "idempotency_payload_conflict")
            self._seen_hashes[event.identifier] = digest
            self._events.append(event)
            return IdempotencyResult(True, False, False, digest, "accepted")

    def aggregate_by_tenant(self) -> dict[str, dict[str, Any]]:
        """Aggregate accepted meter events per tenant for reconciliation."""
        with self._lock:
            summary: dict[str, dict[str, Any]] = {}
            for ev in self._events:
                bucket = summary.setdefault(
                    ev.tenant_id,
                    {
                        "event_count": 0,
                        "total_value": 0,
                        "total_prompt_tokens": 0,
                        "total_completion_tokens": 0,
                        "total_cached_tokens": 0,
                        "total_provider_cost_usd": D_ZERO,
                    },
                )
                bucket["event_count"] += 1
                bucket["total_value"] += ev.value
                bucket["total_prompt_tokens"] += ev.prompt_tokens
                bucket["total_completion_tokens"] += ev.completion_tokens
                bucket["total_cached_tokens"] += ev.cached_tokens
                bucket["total_provider_cost_usd"] += ev.provider_cost_usd
            return summary

    def export_jsonl(self) -> str:
        """Export buffered events as deterministic JSONL batch for async workers."""
        with self._lock:
            lines = [
                json.dumps(ev.canonical_payload(), sort_keys=True, separators=(",", ":"))
                for ev in self._events
            ]
            return "\n".join(lines)

    def drain(self) -> list[MeterEvent]:
        """Return and clear buffered events while retaining idempotency keys."""
        with self._lock:
            drained = list(self._events)
            self._events.clear()
            return drained

    def count(self) -> int:
        with self._lock:
            return len(self._events)


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Result of Stripe-Signature HMAC-SHA256 verification and replay check."""

    valid: bool
    timestamp: int | None
    matched_signature: str | None
    reason: str


class StripeWebhookVerifier:
    """Zero-dependency Stripe webhook signature verifier with replay protection.

    Supports multi-v1 signature headers for rolling secret rotation,
    constant-time digest comparison, timestamp skew validation, and
    processed event ID deduplication.
    """

    def __init__(
        self,
        signing_secret: str,
        tolerance_seconds: int = 300,
        clock_fn: Any | None = None,
    ) -> None:
        if not signing_secret:
            raise ValueError("signing_secret must not be empty")
        self._secret = signing_secret.encode("utf-8")
        self._tolerance = tolerance_seconds
        self._clock = clock_fn or time.time
        self._lock = threading.RLock()
        self._processed_events: dict[str, int] = {}

    def compute_signature(self, payload: bytes | str, timestamp: int) -> str:
        """Generate Stripe v1 HMAC-SHA256 hex signature for testing or outbound signing."""
        raw = payload.encode("utf-8") if isinstance(payload, str) else payload
        signed_payload = f"{timestamp}.".encode("utf-8") + raw
        return hmac.new(self._secret, signed_payload, hashlib.sha256).hexdigest()

    def build_header(self, payload: bytes | str, timestamp: int) -> str:
        sig = self.compute_signature(payload, timestamp)
        return f"t={timestamp},v1={sig}"

    def parse_header(self, signature_header: str) -> tuple[int | None, list[str]]:
        if not signature_header or not isinstance(signature_header, str):
            return None, []
        timestamp: int | None = None
        v1_sigs: list[str] = []
        for part in signature_header.split(","):
            piece = part.strip()
            if "=" not in piece:
                continue
            key, val = piece.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key == "t":
                if not val.isdigit():
                    return None, []
                timestamp = int(val)
            elif key == "v1" and val:
                v1_sigs.append(val)
        return timestamp, v1_sigs

    def verify(
        self,
        payload: bytes | str,
        signature_header: str,
        event_id: str | None = None,
    ) -> WebhookVerificationResult:
        timestamp, v1_sigs = self.parse_header(signature_header)
        if timestamp is None or not v1_sigs:
            return WebhookVerificationResult(False, None, None, "malformed_signature_header")

        now = int(self._clock())
        if abs(now - timestamp) > self._tolerance:
            return WebhookVerificationResult(False, timestamp, None, "timestamp_outside_tolerance")

        expected = self.compute_signature(payload, timestamp)
        matched: str | None = None
        for candidate in v1_sigs:
            if hmac.compare_digest(expected, candidate):
                matched = candidate
                break

        if matched is None:
            return WebhookVerificationResult(False, timestamp, None, "signature_mismatch")

        if event_id is not None:
            with self._lock:
                if event_id in self._processed_events:
                    return WebhookVerificationResult(False, timestamp, matched, "replayed_event_id")
                self._processed_events[event_id] = now

        return WebhookVerificationResult(True, timestamp, matched, "verified")


@dataclass
class SubscriptionRecord:
    """Authoritative local projection of a tenant's Stripe subscription."""

    tenant_id: str
    stripe_customer_id: str
    stripe_subscription_id: str
    tier: PlanTier
    state: SubscriptionState = SubscriptionState.INCOMPLETE
    last_event_ts: int = 0
    grace_until_ts: int = 0
    history: list[tuple[int, str, str, str]] = field(default_factory=list)


class SubscriptionStateMachine:
    """Monotonic, out-of-order-safe subscription state machine for webhook sync."""

    EVENT_TRANSITIONS: dict[str, dict[SubscriptionState, SubscriptionState]] = {
        "customer.subscription.created": {
            SubscriptionState.INCOMPLETE: SubscriptionState.ACTIVE,
            SubscriptionState.TRIALING: SubscriptionState.TRIALING,
            SubscriptionState.ACTIVE: SubscriptionState.ACTIVE,
        },
        "customer.subscription.trial_started": {
            SubscriptionState.INCOMPLETE: SubscriptionState.TRIALING,
        },
        "invoice.payment_succeeded": {
            SubscriptionState.INCOMPLETE: SubscriptionState.ACTIVE,
            SubscriptionState.TRIALING: SubscriptionState.ACTIVE,
            SubscriptionState.ACTIVE: SubscriptionState.ACTIVE,
            SubscriptionState.PAST_DUE: SubscriptionState.ACTIVE,
            SubscriptionState.UNPAID: SubscriptionState.ACTIVE,
        },
        "invoice.payment_failed": {
            SubscriptionState.ACTIVE: SubscriptionState.PAST_DUE,
            SubscriptionState.TRIALING: SubscriptionState.PAST_DUE,
            SubscriptionState.PAST_DUE: SubscriptionState.UNPAID,
        },
        "customer.subscription.paused": {
            SubscriptionState.ACTIVE: SubscriptionState.PAUSED,
            SubscriptionState.PAST_DUE: SubscriptionState.PAUSED,
        },
        "customer.subscription.resumed": {
            SubscriptionState.PAUSED: SubscriptionState.ACTIVE,
        },
        "customer.subscription.deleted": {
            SubscriptionState.INCOMPLETE: SubscriptionState.CANCELED,
            SubscriptionState.TRIALING: SubscriptionState.CANCELED,
            SubscriptionState.ACTIVE: SubscriptionState.CANCELED,
            SubscriptionState.PAST_DUE: SubscriptionState.CANCELED,
            SubscriptionState.UNPAID: SubscriptionState.CANCELED,
            SubscriptionState.PAUSED: SubscriptionState.CANCELED,
            SubscriptionState.CANCELED: SubscriptionState.CANCELED,
        },
    }

    def __init__(self, grace_period_sec: int = 72 * 3600) -> None:
        self._grace_period_sec = grace_period_sec
        self._lock = threading.RLock()
        self._records: dict[str, SubscriptionRecord] = {}

    def register(self, record: SubscriptionRecord) -> None:
        with self._lock:
            self._records[record.tenant_id] = record

    def get(self, tenant_id: str) -> SubscriptionRecord | None:
        with self._lock:
            return self._records.get(tenant_id)

    def apply_event(
        self,
        tenant_id: str,
        event_type: str,
        event_created_ts: int,
    ) -> tuple[bool, SubscriptionState, str]:
        with self._lock:
            rec = self._records.get(tenant_id)
            if rec is None:
                return False, SubscriptionState.CANCELED, "unknown_tenant"

            if event_created_ts < rec.last_event_ts:
                return False, rec.state, "stale_out_of_order_event"

            allowed = self.EVENT_TRANSITIONS.get(event_type)
            if allowed is None:
                return False, rec.state, "unsupported_event_type"

            next_state = allowed.get(rec.state)
            if next_state is None:
                return False, rec.state, "invalid_state_transition"

            prev_state = rec.state
            rec.state = next_state
            rec.last_event_ts = event_created_ts
            if next_state == SubscriptionState.PAST_DUE:
                rec.grace_until_ts = event_created_ts + self._grace_period_sec
            elif next_state == SubscriptionState.ACTIVE:
                rec.grace_until_ts = 0

            rec.history.append((event_created_ts, event_type, prev_state.value, next_state.value))
            return True, next_state, "transitioned"

    def has_active_entitlement(self, tenant_id: str, now_ts: int) -> bool:
        with self._lock:
            rec = self._records.get(tenant_id)
            if rec is None:
                return False
            if rec.state in (SubscriptionState.ACTIVE, SubscriptionState.TRIALING):
                return True
            if rec.state == SubscriptionState.PAST_DUE and now_ts <= rec.grace_until_ts:
                return True
            return False


@dataclass(frozen=True)
class LedgerEntry:
    """Immutable double-entry accounting line."""

    entry_id: str
    tenant_id: str
    entry_type: LedgerEntryType
    amount_credits: Decimal
    debit_account: str
    credit_account: str
    reference_id: str
    timestamp: int
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ReservationHandle:
    """Pessimistic hold on prepaid credits prior to executing an LLM call."""

    reservation_id: str
    tenant_id: str
    reserved_credits: Decimal
    created_at: int
    expires_at: int
    status: str = "OPEN"  # OPEN, CAPTURED, RELEASED, EXPIRED


class AtomicCreditLedger:
    """Thread-safe double-entry prepaid credit ledger with reservation holds.

    Accounts per tenant:
    - treasury:issuance (source of granted credits)
    - tenant:{id}:available (spendable credit balance)
    - tenant:{id}:reserved (in-flight pessimistic holds)
    - revenue:consumed (settled AI usage credits)
    - revenue:overage (billed overage credits beyond included pool)
    """

    def __init__(self, clock_fn: Any | None = None) -> None:
        self._clock = clock_fn or time.time
        self._lock = threading.RLock()
        self._entries: list[LedgerEntry] = []
        self._balances: dict[str, Decimal] = {}
        self._reservations: dict[str, ReservationHandle] = {}
        self._reference_ids: set[str] = set()
        self._seq = 0

    def _post(
        self,
        tenant_id: str,
        entry_type: LedgerEntryType,
        amount: Decimal,
        debit_account: str,
        credit_account: str,
        reference_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> LedgerEntry:
        if amount <= D_ZERO:
            raise ValueError("ledger entry amount must be strictly positive")
        if reference_id in self._reference_ids:
            raise ValueError(f"duplicate reference_id: {reference_id}")
        self._seq += 1
        entry = LedgerEntry(
            entry_id=f"led_{self._seq:08d}",
            tenant_id=tenant_id,
            entry_type=entry_type,
            amount_credits=amount.quantize(D_QUANT_CREDIT, rounding=ROUND_HALF_UP),
            debit_account=debit_account,
            credit_account=credit_account,
            reference_id=reference_id,
            timestamp=int(self._clock()),
            metadata=dict(metadata or {}),
        )
        self._balances[debit_account] = self._balances.get(debit_account, D_ZERO) - entry.amount_credits
        self._balances[credit_account] = self._balances.get(credit_account, D_ZERO) + entry.amount_credits
        self._reference_ids.add(reference_id)
        self._entries.append(entry)
        return entry

    def available_balance(self, tenant_id: str) -> Decimal:
        with self._lock:
            return self._balances.get(f"tenant:{tenant_id}:available", D_ZERO)

    def reserved_balance(self, tenant_id: str) -> Decimal:
        with self._lock:
            return self._balances.get(f"tenant:{tenant_id}:reserved", D_ZERO)

    def consumed_total(self, tenant_id: str) -> Decimal:
        with self._lock:
            return sum(
                (
                    e.amount_credits
                    for e in self._entries
                    if e.tenant_id == tenant_id and e.entry_type == LedgerEntryType.CAPTURE
                ),
                D_ZERO,
            )

    def grant_credits(
        self, tenant_id: str, amount: Decimal, reference_id: str
    ) -> LedgerEntry:
        with self._lock:
            return self._post(
                tenant_id=tenant_id,
                entry_type=LedgerEntryType.GRANT,
                amount=Decimal(amount),
                debit_account="treasury:issuance",
                credit_account=f"tenant:{tenant_id}:available",
                reference_id=reference_id,
            )

    def reserve_credits(
        self,
        tenant_id: str,
        estimated_credits: Decimal,
        reservation_id: str,
        ttl_seconds: int = 120,
    ) -> ReservationHandle:
        est = Decimal(estimated_credits).quantize(D_QUANT_CREDIT, rounding=ROUND_HALF_UP)
        if est <= D_ZERO:
            raise ValueError("estimated_credits must be positive")
        with self._lock:
            if reservation_id in self._reservations:
                raise ValueError(f"duplicate reservation_id: {reservation_id}")
            avail = self.available_balance(tenant_id)
            if avail < est:
                raise InsufficientCreditsError(
                    f"tenant={tenant_id} available={avail} required={est}"
                )
            now = int(self._clock())
            self._post(
                tenant_id=tenant_id,
                entry_type=LedgerEntryType.RESERVE,
                amount=est,
                debit_account=f"tenant:{tenant_id}:available",
                credit_account=f"tenant:{tenant_id}:reserved",
                reference_id=f"res:{reservation_id}",
            )
            handle = ReservationHandle(
                reservation_id=reservation_id,
                tenant_id=tenant_id,
                reserved_credits=est,
                created_at=now,
                expires_at=now + ttl_seconds,
                status="OPEN",
            )
            self._reservations[reservation_id] = handle
            return handle

    def capture_reservation(
        self,
        reservation_id: str,
        actual_credits: Decimal,
        allow_overage: bool = False,
    ) -> list[LedgerEntry]:
        actual = Decimal(actual_credits).quantize(D_QUANT_CREDIT, rounding=ROUND_HALF_UP)
        if actual < D_ZERO:
            raise ValueError("actual_credits must be non-negative")
        with self._lock:
            handle = self._reservations.get(reservation_id)
            if handle is None:
                raise KeyError(f"unknown reservation_id: {reservation_id}")
            if handle.status != "OPEN":
                raise ValueError(f"reservation {reservation_id} is {handle.status}, not OPEN")

            entries: list[LedgerEntry] = []
            tenant_id = handle.tenant_id
            reserved = handle.reserved_credits

            if actual == D_ZERO:
                entries.append(
                    self._post(
                        tenant_id=tenant_id,
                        entry_type=LedgerEntryType.RELEASE,
                        amount=reserved,
                        debit_account=f"tenant:{tenant_id}:reserved",
                        credit_account=f"tenant:{tenant_id}:available",
                        reference_id=f"rel:{reservation_id}",
                    )
                )
                handle.status = "RELEASED"
                return entries

            captured_from_hold = min(actual, reserved)
            entries.append(
                self._post(
                    tenant_id=tenant_id,
                    entry_type=LedgerEntryType.CAPTURE,
                    amount=captured_from_hold,
                    debit_account=f"tenant:{tenant_id}:reserved",
                    credit_account="revenue:consumed",
                    reference_id=f"cap:{reservation_id}",
                )
            )

            if actual < reserved:
                remainder = reserved - actual
                entries.append(
                    self._post(
                        tenant_id=tenant_id,
                        entry_type=LedgerEntryType.RELEASE,
                        amount=remainder,
                        debit_account=f"tenant:{tenant_id}:reserved",
                        credit_account=f"tenant:{tenant_id}:available",
                        reference_id=f"rel:{reservation_id}",
                    )
                )
            elif actual > reserved:
                extra = actual - reserved
                avail = self.available_balance(tenant_id)
                if avail >= extra:
                    entries.append(
                        self._post(
                            tenant_id=tenant_id,
                            entry_type=LedgerEntryType.CAPTURE,
                            amount=extra,
                            debit_account=f"tenant:{tenant_id}:available",
                            credit_account="revenue:consumed",
                            reference_id=f"cap_extra:{reservation_id}",
                        )
                    )
                elif allow_overage:
                    entries.append(
                        self._post(
                            tenant_id=tenant_id,
                            entry_type=LedgerEntryType.OVERAGE_CHARGE,
                            amount=extra,
                            debit_account=f"tenant:{tenant_id}:overage_ar",
                            credit_account="revenue:overage",
                            reference_id=f"ovg:{reservation_id}",
                        )
                    )
                else:
                    raise InsufficientCreditsError(
                        f"actual usage {actual} exceeds hold {reserved} and available {avail}"
                    )

            handle.status = "CAPTURED"
            return entries

    def release_reservation(self, reservation_id: str) -> LedgerEntry:
        with self._lock:
            handle = self._reservations.get(reservation_id)
            if handle is None:
                raise KeyError(f"unknown reservation_id: {reservation_id}")
            if handle.status != "OPEN":
                raise ValueError(f"reservation {reservation_id} is {handle.status}, not OPEN")
            entry = self._post(
                tenant_id=handle.tenant_id,
                entry_type=LedgerEntryType.RELEASE,
                amount=handle.reserved_credits,
                debit_account=f"tenant:{handle.tenant_id}:reserved",
                credit_account=f"tenant:{handle.tenant_id}:available",
                reference_id=f"rel:{reservation_id}",
            )
            handle.status = "RELEASED"
            return entry

    def expire_stale_reservations(self) -> list[str]:
        """Release all OPEN holds whose TTL has elapsed so stuck streams never leak balance."""
        now = int(self._clock())
        expired_ids: list[str] = []
        with self._lock:
            for res_id, handle in self._reservations.items():
                if handle.status == "OPEN" and now >= handle.expires_at:
                    self._post(
                        tenant_id=handle.tenant_id,
                        entry_type=LedgerEntryType.EXPIRY,
                        amount=handle.reserved_credits,
                        debit_account=f"tenant:{handle.tenant_id}:reserved",
                        credit_account=f"tenant:{handle.tenant_id}:available",
                        reference_id=f"exp:{res_id}",
                    )
                    handle.status = "EXPIRED"
                    expired_ids.append(res_id)
        return expired_ids

    def refund_credits(
        self, tenant_id: str, amount: Decimal, reference_id: str
    ) -> LedgerEntry:
        with self._lock:
            return self._post(
                tenant_id=tenant_id,
                entry_type=LedgerEntryType.REFUND,
                amount=Decimal(amount),
                debit_account="revenue:consumed",
                credit_account=f"tenant:{tenant_id}:available",
                reference_id=reference_id,
            )

    def verify_trial_balance(self) -> tuple[bool, Decimal]:
        """Double-entry invariant: sum of all account balances must equal exactly 0."""
        with self._lock:
            net = sum(self._balances.values(), D_ZERO)
            return net == D_ZERO, net

    def reconcile_with_meter_events(
        self,
        tenant_id: str,
        meter_summary: dict[str, dict[str, Any]],
        credits_per_meter_unit: Decimal = Decimal("1"),
    ) -> dict[str, Any]:
        """Compare internal captured credits against Stripe Meter aggregated totals."""
        with self._lock:
            ledger_credits = self.consumed_total(tenant_id)
            meter_bucket = meter_summary.get(tenant_id, {})
            meter_units = Decimal(str(meter_bucket.get("total_value", 0)))
            meter_credits = (meter_units * credits_per_meter_unit).quantize(
                D_QUANT_CREDIT, rounding=ROUND_HALF_UP
            )
            delta = ledger_credits - meter_credits
            denom = max(ledger_credits, meter_credits, Decimal("1"))
            discrepancy_pct = (abs(delta) / denom * D_HUNDRED).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            return {
                "tenant_id": tenant_id,
                "ledger_credits": ledger_credits,
                "meter_credits": meter_credits,
                "delta_credits": delta,
                "discrepancy_pct": discrepancy_pct,
                "balanced": delta == D_ZERO,
            }


class InsufficientCreditsError(Exception):
    """Raised when a tenant lacks spendable prepaid credits for a reservation."""


@dataclass(frozen=True)
class MarginDecision:
    """Real-time unit-economics evaluation for an incoming AI request."""

    action: MarginAction
    gross_margin_pct: Decimal
    revenue_usd: Decimal
    cogs_usd: Decimal
    utilization_pct: Decimal
    recommended_model_tier: str
    reason: str


class GrossMarginGuard:
    """Per-tenant gross margin protector and soft/hard overage gate.

    Maps cumulative LLM provider COGS plus infrastructure overhead against
    the tenant's monthly seat revenue and billed overages to protect target
    gross margins (default >= 75%).
    """

    def __init__(self, infra_overhead_ratio: Decimal = Decimal("0.05")) -> None:
        self._infra_ratio = infra_overhead_ratio

    def evaluate(
        self,
        policy: PlanPolicy,
        used_credits: Decimal,
        cumulative_llm_cogs_usd: Decimal,
        projected_request_credits: Decimal,
        projected_request_cogs_usd: Decimal,
    ) -> MarginDecision:
        total_credits = used_credits + projected_request_credits
        overage_credits = max(D_ZERO, total_credits - policy.included_credits)
        overage_revenue = (
            overage_credits * policy.overage_unit_usd if policy.allow_overage else D_ZERO
        )
        revenue_usd = (policy.monthly_seat_usd + overage_revenue).quantize(
            D_QUANT_USD, rounding=ROUND_HALF_UP
        )
        infra_cost = (revenue_usd * self._infra_ratio).quantize(
            D_QUANT_USD, rounding=ROUND_HALF_UP
        )
        total_cogs = (
            cumulative_llm_cogs_usd + projected_request_cogs_usd + infra_cost
        ).quantize(D_QUANT_USD, rounding=ROUND_HALF_UP)

        if revenue_usd > D_ZERO:
            gross_margin_pct = ((revenue_usd - total_cogs) / revenue_usd * D_HUNDRED).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
        else:
            gross_margin_pct = Decimal("-100.00") if total_cogs > D_ZERO else D_ZERO

        if policy.included_credits > D_ZERO:
            utilization_pct = (total_credits / policy.included_credits * D_HUNDRED).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
        else:
            utilization_pct = D_HUNDRED

        # Hard cap enforcement when overage is disabled.
        if total_credits > policy.hard_limit_credits():
            if policy.allow_overage:
                if gross_margin_pct < policy.target_gross_margin_pct:
                    return MarginDecision(
                        action=MarginAction.DOWNGRADE_MODEL,
                        gross_margin_pct=gross_margin_pct,
                        revenue_usd=revenue_usd,
                        cogs_usd=total_cogs,
                        utilization_pct=utilization_pct,
                        recommended_model_tier=policy.degraded_model_tier,
                        reason="overage_margin_compression_downgrade",
                    )
                return MarginDecision(
                    action=MarginAction.BILL_OVERAGE,
                    gross_margin_pct=gross_margin_pct,
                    revenue_usd=revenue_usd,
                    cogs_usd=total_cogs,
                    utilization_pct=utilization_pct,
                    recommended_model_tier=policy.default_model_tier,
                    reason="overage_metering_active",
                )
            return MarginDecision(
                action=MarginAction.BLOCK_HARD,
                gross_margin_pct=gross_margin_pct,
                revenue_usd=revenue_usd,
                cogs_usd=total_cogs,
                utilization_pct=utilization_pct,
                recommended_model_tier=policy.degraded_model_tier,
                reason="hard_credit_cap_exceeded",
            )

        # Free tier with zero revenue gets strict cap protection.
        if policy.tier == PlanTier.FREE and total_credits >= policy.soft_limit_credits():
            return MarginDecision(
                action=MarginAction.THROTTLE_SOFT,
                gross_margin_pct=gross_margin_pct,
                revenue_usd=revenue_usd,
                cogs_usd=total_cogs,
                utilization_pct=utilization_pct,
                recommended_model_tier=policy.degraded_model_tier,
                reason="free_tier_soft_throttle",
            )

        # Gross margin protection on paid plans.
        if policy.monthly_seat_usd > D_ZERO and gross_margin_pct < policy.target_gross_margin_pct:
            return MarginDecision(
                action=MarginAction.DOWNGRADE_MODEL,
                gross_margin_pct=gross_margin_pct,
                revenue_usd=revenue_usd,
                cogs_usd=total_cogs,
                utilization_pct=utilization_pct,
                recommended_model_tier=policy.degraded_model_tier,
                reason="gross_margin_below_target",
            )

        if total_credits >= policy.soft_limit_credits():
            return MarginDecision(
                action=MarginAction.THROTTLE_SOFT,
                gross_margin_pct=gross_margin_pct,
                revenue_usd=revenue_usd,
                cogs_usd=total_cogs,
                utilization_pct=utilization_pct,
                recommended_model_tier=policy.default_model_tier,
                reason="soft_credit_threshold_reached",
            )

        return MarginDecision(
            action=MarginAction.ALLOW,
            gross_margin_pct=gross_margin_pct,
            revenue_usd=revenue_usd,
            cogs_usd=total_cogs,
            utilization_pct=utilization_pct,
            recommended_model_tier=policy.default_model_tier,
            reason="within_budget_and_margin",
        )
