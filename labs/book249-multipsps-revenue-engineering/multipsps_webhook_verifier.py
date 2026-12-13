#!/usr/bin/env python3
"""
Book249 Production Lab Module 1: Multi-PSP Webhook Verifier & Event Normalizer.
Zero external dependencies (Python 3.11+ stdlib only).
Supports:
  - Stripe (`Stripe-Signature: t=...,v1=...` with multi-v1 key rotation & replay skew window)
  - Paddle (`Paddle-Signature: ts=...;h1=...` with multi-h1 key rotation & replay skew window)
  - Polar.sh / Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature` v1,<base64>)
Normalizes verified payloads into strict CanonicalRevenueEvent records using Decimal currency math.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

SUPPORTED_PSPS = ("stripe", "paddle", "polar")

EVENT_MAP: dict[tuple[str, str], str] = {
    ("stripe", "checkout.session.completed"): "checkout.completed",
    ("stripe", "invoice.paid"): "invoice.paid",
    ("stripe", "invoice.payment_failed"): "invoice.payment_failed",
    ("stripe", "customer.subscription.created"): "subscription.activated",
    ("stripe", "customer.subscription.deleted"): "subscription.canceled",
    ("stripe", "charge.refunded"): "refund.created",
    ("stripe", "charge.dispute.created"): "dispute.opened",
    ("paddle", "transaction.completed"): "invoice.paid",
    ("paddle", "transaction.payment_failed"): "invoice.payment_failed",
    ("paddle", "subscription.activated"): "subscription.activated",
    ("paddle", "subscription.canceled"): "subscription.canceled",
    ("paddle", "adjustment.created"): "refund.created",
    ("polar", "order.paid"): "invoice.paid",
    ("polar", "checkout.updated"): "checkout.completed",
    ("polar", "subscription.active"): "subscription.activated",
    ("polar", "subscription.revoked"): "subscription.canceled",
    ("polar", "order.refunded"): "refund.created",
    ("polar", "benefit_grant.revoked"): "dispute.opened",
}


@dataclass(frozen=True)
class CanonicalRevenueEvent:
    psp: str
    event_id: str
    canonical_type: str
    occurred_at: int
    customer_id: str
    subscription_id: str
    currency: str
    gross_amount: Decimal
    tax_amount: Decimal
    psp_fee_amount: Decimal
    is_merchant_of_record: bool
    payload_sha256: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["gross_amount"] = str(self.gross_amount)
        d["tax_amount"] = str(self.tax_amount)
        d["psp_fee_amount"] = str(self.psp_fee_amount)
        return d


def _to_decimal(val: Any, default: str = "0.00") -> Decimal:
    if val is None or val == "":
        return Decimal(default)
    try:
        return Decimal(str(val))
    except InvalidOperation as exc:
        raise ValueError(f"Invalid decimal monetary value: {val!r}") from exc


def sign_stripe_header(secret: str, timestamp: int, raw_body: bytes) -> str:
    sig = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode("utf-8") + raw_body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={sig}"


def verify_stripe_signature(
    secrets: list[str],
    header: str,
    raw_body: bytes,
    *,
    now: int | None = None,
    tolerance_seconds: int = 300,
) -> tuple[bool, str, int]:
    ts_str = None
    v1_sigs: list[str] = []
    for part in header.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if k == "t":
            ts_str = v
        elif k == "v1":
            v1_sigs.append(v)
    if not ts_str or not v1_sigs:
        return False, "Missing Stripe t or v1 signature component.", 0
    try:
        ts = int(ts_str)
    except ValueError:
        return False, "Invalid Stripe timestamp integer.", 0
    cur = int(time.time()) if now is None else now
    if abs(cur - ts) > tolerance_seconds:
        return False, f"Stripe timestamp outside {tolerance_seconds}s tolerance.", ts
    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    for sec in secrets:
        expected = hmac.new(sec.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        if any(hmac.compare_digest(expected, cand) for cand in v1_sigs):
            return True, "OK", ts
    return False, "Stripe HMAC-SHA256 mismatch across all active secrets.", ts


def sign_paddle_header(secret: str, timestamp: int, raw_body: bytes) -> str:
    sig = hmac.new(secret.encode("utf-8"), f"{timestamp}:".encode("utf-8") + raw_body, hashlib.sha256).hexdigest()
    return f"ts={timestamp};h1={sig}"


def verify_paddle_signature(
    secrets: list[str],
    header: str,
    raw_body: bytes,
    *,
    now: int | None = None,
    tolerance_seconds: int = 300,
) -> tuple[bool, str, int]:
    ts_str = None
    h1_sigs: list[str] = []
    for part in header.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if k == "ts":
            ts_str = v
        elif k == "h1":
            h1_sigs.append(v)
    if not ts_str or not h1_sigs:
        return False, "Missing Paddle ts or h1 signature component.", 0
    try:
        ts = int(ts_str)
    except ValueError:
        return False, "Invalid Paddle timestamp integer.", 0
    cur = int(time.time()) if now is None else now
    if abs(cur - ts) > tolerance_seconds:
        return False, f"Paddle timestamp outside {tolerance_seconds}s tolerance.", ts
    signed_payload = f"{ts}:".encode("utf-8") + raw_body
    for sec in secrets:
        expected = hmac.new(sec.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        if any(hmac.compare_digest(expected, cand) for cand in h1_sigs):
            return True, "OK", ts
    return False, "Paddle HMAC-SHA256 mismatch across all active secrets.", ts


def _decode_standard_webhook_secret(secret: str) -> bytes:
    raw = secret[6:] if secret.startswith("whsec_") else secret
    try:
        return base64.b64decode(raw, validate=True)
    except Exception:
        return raw.encode("utf-8")


def sign_polar_headers(secret: str, webhook_id: str, timestamp: int, raw_body: bytes) -> dict[str, str]:
    key = _decode_standard_webhook_secret(secret)
    signed = f"{webhook_id}.{timestamp}.".encode("utf-8") + raw_body
    digest = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode("ascii")
    return {
        "webhook-id": webhook_id,
        "webhook-timestamp": str(timestamp),
        "webhook-signature": f"v1,{digest}",
    }


def verify_polar_signature(
    secrets: list[str],
    headers: dict[str, str],
    raw_body: bytes,
    *,
    now: int | None = None,
    tolerance_seconds: int = 300,
) -> tuple[bool, str, int]:
    norm_h = {k.lower(): v for k, v in headers.items()}
    wid = norm_h.get("webhook-id", "").strip()
    wts = norm_h.get("webhook-timestamp", "").strip()
    wsig = norm_h.get("webhook-signature", "").strip()
    if not wid or not wts or not wsig:
        return False, "Missing Standard Webhooks headers (webhook-id/timestamp/signature).", 0
    try:
        ts = int(wts)
    except ValueError:
        return False, "Invalid Polar webhook-timestamp.", 0
    cur = int(time.time()) if now is None else now
    if abs(cur - ts) > tolerance_seconds:
        return False, f"Polar timestamp outside {tolerance_seconds}s tolerance.", ts

    candidates: list[str] = []
    for token in wsig.split():
        if token.startswith("v1,"):
            candidates.append(token[3:])
    if not candidates:
        return False, "No v1 signature entries in webhook-signature.", ts

    signed = f"{wid}.{ts}.".encode("utf-8") + raw_body
    for sec in secrets:
        key = _decode_standard_webhook_secret(sec)
        expected = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode("ascii")
        if any(hmac.compare_digest(expected, cand) for cand in candidates):
            return True, "OK", ts
    return False, "Polar Standard Webhooks HMAC mismatch.", ts


def verify_and_normalize_webhook(
    psp: str,
    headers: dict[str, str],
    raw_body: bytes,
    secrets: list[str],
    *,
    now: int | None = None,
    tolerance_seconds: int = 300,
) -> CanonicalRevenueEvent:
    psp_l = psp.lower().strip()
    if psp_l not in SUPPORTED_PSPS:
        raise ValueError(f"Unsupported PSP: {psp}")
    norm_h = {k.lower(): v for k, v in headers.items()}

    if psp_l == "stripe":
        ok, msg, ts = verify_stripe_signature(secrets, norm_h.get("stripe-signature", ""), raw_body, now=now, tolerance_seconds=tolerance_seconds)
    elif psp_l == "paddle":
        ok, msg, ts = verify_paddle_signature(secrets, norm_h.get("paddle-signature", ""), raw_body, now=now, tolerance_seconds=tolerance_seconds)
    else:
        ok, msg, ts = verify_polar_signature(secrets, norm_h, raw_body, now=now, tolerance_seconds=tolerance_seconds)

    if not ok:
        raise PermissionError(msg)

    payload = json.loads(raw_body.decode("utf-8"))
    raw_type = str(payload.get("type") or payload.get("event_type") or "")
    canonical_type = EVENT_MAP.get((psp_l, raw_type))
    if not canonical_type:
        raise ValueError(f"Unmapped PSP event type: {psp_l}/{raw_type}")

    data = payload.get("data", {})
    event_id = str(payload.get("id") or payload.get("event_id") or norm_h.get("webhook-id") or "")
    if not event_id:
        raise ValueError("Missing event_id in webhook payload.")

    currency = str(data.get("currency", "USD")).upper()
    if len(currency) != 3 or not currency.isalpha():
        raise ValueError(f"Invalid ISO-4217 currency code: {currency}")

    # Convert integer minor units (cents) or decimal strings cleanly
    if "amount_cents" in data:
        gross = (Decimal(int(data["amount_cents"])) / Decimal("100")).quantize(Decimal("0.01"))
    else:
        gross = _to_decimal(data.get("gross_amount", "0.00")).quantize(Decimal("0.01"))

    tax = _to_decimal(data.get("tax_amount", "0.00")).quantize(Decimal("0.01"))
    fee = _to_decimal(data.get("psp_fee_amount", "0.00")).quantize(Decimal("0.01"))
    occurred_at = int(payload.get("created") or payload.get("occurred_at") or ts)

    return CanonicalRevenueEvent(
        psp=psp_l,
        event_id=event_id,
        canonical_type=canonical_type,
        occurred_at=occurred_at,
        customer_id=str(data.get("customer_id", "cust_unknown")),
        subscription_id=str(data.get("subscription_id", "sub_one_time")),
        currency=currency,
        gross_amount=gross,
        tax_amount=tax,
        psp_fee_amount=fee,
        is_merchant_of_record=(psp_l in {"paddle", "polar"}),
        payload_sha256=hashlib.sha256(raw_body).hexdigest(),
    )
