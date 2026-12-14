#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 367 Companion Lab (Lab #136): Double-Entry Ledger, Idempotency Store & Outbox Engine
Zero third-party dependencies. Integer minor-unit accounting + SHA-256 payload conflict guard.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


class IdempotencyConflictError(ValueError):
    """Raised when an idempotency key is reused with a different request payload (HTTP 409)."""


class LedgerImbalanceError(ValueError):
    """Raised when a journal entry violates debits == credits or minor-unit integer rules."""


@dataclass(frozen=True)
class LedgerLeg:
    account_id: str
    direction: str  # "DEBIT" or "CREDIT"
    amount_minor: int
    currency: str = "USD"


@dataclass(frozen=True)
class JournalEntry:
    seq: int
    tx_id: str
    idempotency_key: str
    payload_sha256: str
    legs: Tuple[LedgerLeg, ...]


class DoubleEntryLedger:
    def __init__(self) -> None:
        self._entries: List[JournalEntry] = []
        self._balances: Dict[Tuple[str, str], int] = {}
        self._idem_cache: Dict[str, Tuple[str, JournalEntry]] = {}
        self._outbox: List[Dict[str, Any]] = []

    @staticmethod
    def _canonical_hash(payload: Dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def post_transaction(
        self,
        tenant_id: str,
        route: str,
        idempotency_key: str,
        legs: List[LedgerLeg],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Tuple[JournalEntry, bool]:
        if not idempotency_key or not tenant_id:
            raise ValueError("tenant_id and idempotency_key are required")
        if len(legs) < 2:
            raise LedgerImbalanceError("Double-entry transaction requires at least 2 legs")

        scoped_key = f"{tenant_id}:{route}:{idempotency_key}"
        payload_doc = {
            "legs": [
                {
                    "account_id": l.account_id,
                    "direction": l.direction,
                    "amount_minor": l.amount_minor,
                    "currency": l.currency,
                }
                for l in legs
            ],
            "metadata": metadata or {},
        }
        digest = self._canonical_hash(payload_doc)

        if scoped_key in self._idem_cache:
            prev_digest, prev_entry = self._idem_cache[scoped_key]
            if prev_digest != digest:
                raise IdempotencyConflictError(f"409 Conflict: payload mismatch for {scoped_key}")
            return prev_entry, True

        debits_by_ccy: Dict[str, int] = {}
        credits_by_ccy: Dict[str, int] = {}
        for l in legs:
            if isinstance(l.amount_minor, bool) or not isinstance(l.amount_minor, int) or l.amount_minor <= 0:
                raise LedgerImbalanceError("amount_minor must be a positive integer")
            if l.direction == "DEBIT":
                debits_by_ccy[l.currency] = debits_by_ccy.get(l.currency, 0) + l.amount_minor
            elif l.direction == "CREDIT":
                credits_by_ccy[l.currency] = credits_by_ccy.get(l.currency, 0) + l.amount_minor
            else:
                raise LedgerImbalanceError(f"Unsupported leg direction: {l.direction}")

        if debits_by_ccy != credits_by_ccy:
            raise LedgerImbalanceError(f"Unbalanced entry: debits={debits_by_ccy} credits={credits_by_ccy}")

        for l in legs:
            k = (l.account_id, l.currency)
            delta = l.amount_minor if l.direction == "DEBIT" else -l.amount_minor
            self._balances[k] = self._balances.get(k, 0) + delta

        seq = len(self._entries) + 1
        entry = JournalEntry(
            seq=seq,
            tx_id=f"tx_{seq:08d}",
            idempotency_key=scoped_key,
            payload_sha256=digest,
            legs=tuple(legs),
        )
        self._entries.append(entry)
        self._idem_cache[scoped_key] = (digest, entry)
        self._outbox.append({
            "event_id": f"evt_{seq:08d}",
            "tx_id": entry.tx_id,
            "tenant_id": tenant_id,
            "status": "PENDING",
            "attempts": 0,
        })
        return entry, False

    def balance_of(self, account_id: str, currency: str = "USD") -> int:
        return self._balances.get((account_id, currency), 0)

    def net_trial_balance(self, currency: str = "USD") -> int:
        return sum(v for (_, c), v in self._balances.items() if c == currency)

    def outbox_events(self) -> List[Dict[str, Any]]:
        return list(self._outbox)


class WebhookSignerAndOutboxRelay:
    def __init__(self, active_secret: str, previous_secret: Optional[str] = None, replay_window_s: int = 300) -> None:
        self.active_secret = active_secret
        self.previous_secret = previous_secret
        self.replay_window_s = replay_window_s
        self.dlq: List[Dict[str, Any]] = []

    def sign(self, timestamp: int, payload: bytes) -> str:
        signed_msg = f"{timestamp}.".encode("utf-8") + payload
        sig = hmac.new(self.active_secret.encode("utf-8"), signed_msg, hashlib.sha256).hexdigest()
        return f"t={timestamp},v1={sig}"

    def verify(self, header: str, payload: bytes, now_ts: int) -> bool:
        parts = dict(item.split("=", 1) for item in header.split(",") if "=" in item)
        if "t" not in parts or "v1" not in parts:
            return False
        try:
            ts = int(parts["t"])
        except ValueError:
            return False
        if abs(now_ts - ts) > self.replay_window_s:
            return False
        signed_msg = f"{ts}.".encode("utf-8") + payload
        secrets = [self.active_secret] + ([self.previous_secret] if self.previous_secret else [])
        for sec in secrets:
            expected = hmac.new(sec.encode("utf-8"), signed_msg, hashlib.sha256).hexdigest()
            if hmac.compare_digest(expected, parts["v1"]):
                return True
        return False

    @staticmethod
    def compute_backoff_seconds(attempt: int, base_s: float = 2.0, cap_s: float = 3600.0, jitter_factor: float = 0.25) -> float:
        raw = min(cap_s, base_s * (2 ** max(0, attempt - 1)))
        # Deterministic bounded jitter representation for simulation/testing
        return round(raw * (1.0 - jitter_factor * 0.5), 3)

    def dispatch_step(self, event: Dict[str, Any], receiver_ok: bool, max_attempts: int = 5) -> str:
        event["attempts"] = int(event.get("attempts", 0)) + 1
        if receiver_ok:
            event["status"] = "DELIVERED"
            return "DELIVERED"
        if event["attempts"] >= max_attempts:
            event["status"] = "DLQ"
            self.dlq.append(dict(event))
            return "DLQ"
        event["status"] = "RETRY_SCHEDULED"
        event["next_backoff_s"] = self.compute_backoff_seconds(event["attempts"])
        return "RETRY_SCHEDULED"


class WebhookReliabilityCalculator:
    def evaluate_sla(
        self,
        monthly_events: int,
        avg_payment_usd: float,
        naive_duplicate_rate_pct: float = 0.35,
        hardened_duplicate_rate_pct: float = 0.0,
        delivery_success_pct: float = 99.98,
    ) -> Dict[str, Any]:
        naive_dups = monthly_events * (naive_duplicate_rate_pct / 100.0)
        hardened_dups = monthly_events * (hardened_duplicate_rate_pct / 100.0)
        prevented_loss_usd = round((naive_dups - hardened_dups) * avg_payment_usd, 2)
        return {
            "monthly_events": monthly_events,
            "prevented_duplicate_charges": round(naive_dups - hardened_dups, 2),
            "prevented_loss_usd": prevented_loss_usd,
            "delivery_success_pct": delivery_success_pct,
            "sla_met": delivery_success_pct >= 99.95,
        }
