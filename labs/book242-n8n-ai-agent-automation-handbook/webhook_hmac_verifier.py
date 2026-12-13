#!/usr/bin/env python3
"""
n8n Webhook HMAC-SHA256 Signature Verifier & Replay-Protection Engine (Book 242).
Zero-dependency Python 3.11+ constant-time webhook authenticator with timestamp skew
enforcement, bounded nonce deduplication cache, and payload size limits.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass


@dataclass(frozen=True)
class WebhookAuthResult:
    accepted: bool
    status_code: int
    reason: str
    event_digest: str = ""


def sign_webhook_payload(secret: str, timestamp: int, nonce: str, body: bytes) -> str:
    """Compute canonical v1 HMAC-SHA256 webhook signature over '<ts>.<nonce>.<body>'."""
    msg = f"{timestamp}.{nonce}.".encode("utf-8") + body
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"v1={digest}"


class WebhookHMACVerifier:
    """Validates inbound n8n webhook requests against spoofing, tampering, and replay attacks."""

    def __init__(
        self,
        signing_secrets: tuple[str, ...],
        max_skew_seconds: int = 300,
        max_payload_bytes: int = 1_048_576,
    ):
        if not signing_secrets or any(len(s) < 16 for s in signing_secrets):
            raise ValueError("Provide at least one signing secret >= 16 characters")
        self.signing_secrets = signing_secrets
        self.max_skew_seconds = max_skew_seconds
        self.max_payload_bytes = max_payload_bytes
        self._seen_nonces: dict[str, int] = {}

    def _evict_expired(self, now_ts: int) -> None:
        cutoff = now_ts - (self.max_skew_seconds * 2)
        expired = [k for k, ts in self._seen_nonces.items() if ts < cutoff]
        for k in expired:
            del self._seen_nonces[k]

    def verify(
        self,
        signature_header: str,
        timestamp_header: str,
        nonce_header: str,
        body: bytes,
        now_ts: int,
    ) -> WebhookAuthResult:
        if len(body) > self.max_payload_bytes:
            return WebhookAuthResult(False, 413, f"Payload size {len(body)} exceeds {self.max_payload_bytes} byte cap")

        if not signature_header or not timestamp_header or not nonce_header:
            return WebhookAuthResult(False, 401, "Missing required signature, timestamp, or nonce header")

        try:
            req_ts = int(timestamp_header.strip())
        except ValueError:
            return WebhookAuthResult(False, 400, "Invalid integer timestamp header")

        if abs(now_ts - req_ts) > self.max_skew_seconds:
            return WebhookAuthResult(False, 401, f"Timestamp skew {abs(now_ts - req_ts)}s exceeds {self.max_skew_seconds}s window")

        clean_nonce = nonce_header.strip()
        if len(clean_nonce) < 8:
            return WebhookAuthResult(False, 400, "Nonce header too short (min 8 chars)")

        self._evict_expired(now_ts)
        if clean_nonce in self._seen_nonces:
            return WebhookAuthResult(False, 409, f"Replay attack blocked: duplicate nonce '{clean_nonce}'")

        # Support zero-downtime secret rotation across active signing_secrets
        matched = False
        for sec in self.signing_secrets:
            expected = sign_webhook_payload(sec, req_ts, clean_nonce, body)
            if hmac.compare_digest(expected, signature_header.strip()):
                matched = True
                break

        if not matched:
            return WebhookAuthResult(False, 401, "HMAC-SHA256 signature verification failed")

        self._seen_nonces[clean_nonce] = req_ts
        body_hash = hashlib.sha256(body).hexdigest()
        return WebhookAuthResult(True, 202, "Webhook authenticated and accepted", body_hash)
