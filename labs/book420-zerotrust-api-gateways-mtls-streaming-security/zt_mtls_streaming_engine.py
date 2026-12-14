#!/usr/bin/env python3
"""mTLS certificate validator, adaptive token-bucket gateway limiter & streaming event integrity verifier."""
from __future__ import annotations

import hashlib
import hmac
from typing import Any


class MtlsCertificateChainValidator:
    """Validates SPIFFE workload identity SVIDs, TLS 1.3 cipher posture, and rotation windows."""

    def validate(
        self,
        spiffe_id: str,
        tls_version: str,
        ttl_hours: int,
        overlap_pct: float,
        revoked: bool = False,
    ) -> dict[str, Any]:
        if not spiffe_id.startswith("spiffe://") or ttl_hours <= 0:
            raise ValueError("Valid spiffe:// URI and positive ttl_hours required")
        reasons: list[str] = []
        if tls_version != "TLS1.3":
            reasons.append("TLS_VERSION_NOT_1_3")
        if ttl_hours > 24:
            reasons.append("SVID_TTL_EXCEEDS_24H")
        if overlap_pct < 25.0:
            reasons.append("INSUFFICIENT_ROTATION_OVERLAP")
        if revoked:
            reasons.append("CLIENT_CERT_REVOKED")
        return {
            "spiffe_id": spiffe_id,
            "trusted": len(reasons) == 0,
            "reasons": reasons,
        }


class AdaptiveGatewayQuotaLimiter:
    """Deterministic per-tenant token-bucket & burst circuit breaker for API gateways."""

    def evaluate_burst(
        self,
        tenant_id: str,
        capacity: int,
        refill_per_sec: int,
        elapsed_sec: int,
        requests: list[int],
    ) -> dict[str, Any]:
        if not tenant_id or capacity <= 0 or refill_per_sec < 0 or elapsed_sec < 0 or not requests:
            raise ValueError("Valid tenant_id, positive capacity, non-negative timings, and requests required")
        tokens = min(capacity, capacity + elapsed_sec * refill_per_sec)
        allowed = 0
        throttled = 0
        for cost in requests:
            if cost <= 0:
                raise ValueError("Each request token cost must be positive")
            if tokens >= cost:
                tokens -= cost
                allowed += 1
            else:
                throttled += 1
        return {
            "tenant_id": tenant_id,
            "allowed_requests": allowed,
            "throttled_requests": throttled,
            "remaining_tokens": tokens,
            "burst_protected": throttled > 0 or allowed == len(requests),
        }


class StreamingEventIntegrityVerifier:
    """Verifies streaming frame HMAC-SHA256 signatures, <=300s replay window, and nonce uniqueness."""

    def __init__(self, shared_key: str, max_skew_sec: int = 300) -> None:
        if len(shared_key) < 16 or max_skew_sec <= 0:
            raise ValueError("Shared key >= 16 chars and positive max_skew_sec required")
        self._key = shared_key.encode("utf-8")
        self._max_skew_sec = max_skew_sec
        self._seen_nonces: set[str] = set()

    def sign(self, topic: str, timestamp: int, nonce: str, payload_sha256: str) -> str:
        msg = f"{topic}|{timestamp}|{nonce}|{payload_sha256}".encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def verify_frame(
        self,
        topic: str,
        timestamp: int,
        now_timestamp: int,
        nonce: str,
        payload_sha256: str,
        signature: str,
    ) -> dict[str, Any]:
        if abs(now_timestamp - timestamp) > self._max_skew_sec:
            return {"accepted": False, "reason": "REPLAY_WINDOW_EXPIRED"}
        if not nonce or nonce in self._seen_nonces:
            return {"accepted": False, "reason": "NONCE_REPLAY_DETECTED"}
        expected = self.sign(topic, timestamp, nonce, payload_sha256)
        if not hmac.compare_digest(expected, signature):
            return {"accepted": False, "reason": "INVALID_HMAC_SIGNATURE"}
        self._seen_nonces.add(nonce)
        return {"accepted": True, "reason": "OK"}
