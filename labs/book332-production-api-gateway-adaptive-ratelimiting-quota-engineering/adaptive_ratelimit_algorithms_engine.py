#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #119 (Book 332) -- Adaptive Rate-Limiting Algorithms & Concurrency Shedding Engine
Zero-dependency Python 3.11+ stdlib implementation:
- TokenBucketLimiter (cost-weighted, IETF RateLimit headers, exact Retry-After)
- GcraLimiter (Generic Cell Rate Algorithm, zero boundary-edge 2x spikes)
- SlidingWindowCounterLimiter (weighted dual-window interpolation)
- AdaptiveConcurrencyController (AIMD latency-aware concurrency + P0-P3 priority shedding)
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: float
    reset_after_seconds: float
    headers: Dict[str, str]


class TokenBucketLimiter:
    """Deterministic cost-weighted token bucket limiter."""

    def __init__(self, refill_rate_per_sec: float, capacity: float) -> None:
        if refill_rate_per_sec <= 0 or capacity <= 0:
            raise ValueError("refill_rate_per_sec and capacity must be positive")
        self.rate = float(refill_rate_per_sec)
        self.capacity = float(capacity)
        self._buckets: Dict[str, Tuple[float, float]] = {}

    def allow(self, key: str, now: float, cost: float = 1.0) -> RateLimitDecision:
        if cost <= 0:
            raise ValueError("cost must be positive")
        tokens, last_ts = self._buckets.get(key, (self.capacity, now))
        elapsed = max(0.0, now - last_ts)
        tokens = min(self.capacity, tokens + elapsed * self.rate)

        if tokens >= cost:
            tokens -= cost
            self._buckets[key] = (tokens, now)
            reset_s = (self.capacity - tokens) / self.rate
            rem = int(math.floor(tokens))
            hdrs = {
                "RateLimit-Limit": str(int(self.capacity)),
                "RateLimit-Remaining": str(rem),
                "RateLimit-Reset": str(int(math.ceil(reset_s))),
            }
            return RateLimitDecision(True, int(self.capacity), rem, 0.0, reset_s, hdrs)

        deficit = cost - tokens
        retry_after = deficit / self.rate
        self._buckets[key] = (tokens, now)
        reset_s = (self.capacity - tokens) / self.rate
        rem = int(math.floor(tokens))
        hdrs = {
            "RateLimit-Limit": str(int(self.capacity)),
            "RateLimit-Remaining": str(rem),
            "RateLimit-Reset": str(int(math.ceil(reset_s))),
            "Retry-After": str(max(1, int(math.ceil(retry_after)))),
        }
        return RateLimitDecision(False, int(self.capacity), rem, retry_after, reset_s, hdrs)


class GcraLimiter:
    """Generic Cell Rate Algorithm (virtual scheduling / leaky bucket as a meter)."""

    def __init__(self, sustained_rps: float, burst: int) -> None:
        if sustained_rps <= 0 or burst < 1:
            raise ValueError("sustained_rps must be > 0 and burst >= 1")
        self.sustained_rps = float(sustained_rps)
        self.burst = int(burst)
        self.emission_interval = 1.0 / self.sustained_rps
        self.delay_variation_tolerance = self.emission_interval * self.burst
        self._tat: Dict[str, float] = {}

    def allow(self, key: str, now: float, cost: int = 1) -> RateLimitDecision:
        if cost < 1:
            raise ValueError("cost must be >= 1")
        tat = self._tat.get(key, now)
        increment = self.emission_interval * cost
        new_tat = max(tat, now) + increment
        allow_at = new_tat - self.delay_variation_tolerance

        if now < allow_at - 1e-12:
            retry_after = allow_at - now
            reset_after = max(0.0, tat - now)
            hdrs = {
                "RateLimit-Limit": str(self.burst),
                "RateLimit-Remaining": "0",
                "RateLimit-Reset": str(int(math.ceil(reset_after))),
                "Retry-After": str(max(1, int(math.ceil(retry_after)))),
            }
            return RateLimitDecision(False, self.burst, 0, retry_after, reset_after, hdrs)

        self._tat[key] = new_tat
        reset_after = max(0.0, new_tat - now)
        diff = self.delay_variation_tolerance - reset_after
        remaining = max(0, int(math.floor((diff + 1e-12) / self.emission_interval)))
        hdrs = {
            "RateLimit-Limit": str(self.burst),
            "RateLimit-Remaining": str(remaining),
            "RateLimit-Reset": str(int(math.ceil(reset_after))),
        }
        return RateLimitDecision(True, self.burst, remaining, 0.0, reset_after, hdrs)


class SlidingWindowCounterLimiter:
    """Weighted two-bucket sliding window counter mitigating fixed-window boundary spikes."""

    def __init__(self, limit: int, window_seconds: float) -> None:
        if limit < 1 or window_seconds <= 0:
            raise ValueError("limit >= 1 and window_seconds > 0 required")
        self.limit = int(limit)
        self.window = float(window_seconds)
        self._counts: Dict[Tuple[str, int], float] = {}

    def allow(self, key: str, now: float, cost: float = 1.0) -> RateLimitDecision:
        if cost <= 0:
            raise ValueError("cost must be positive")
        win_idx = int(math.floor(now / self.window))
        elapsed_in_win = now - (win_idx * self.window)
        prev_weight = max(0.0, 1.0 - (elapsed_in_win / self.window))
        prev_cnt = self._counts.get((key, win_idx - 1), 0.0)
        cur_cnt = self._counts.get((key, win_idx), 0.0)
        estimated = prev_cnt * prev_weight + cur_cnt

        reset_s = self.window - elapsed_in_win
        if estimated + cost <= self.limit + 1e-9:
            self._counts[(key, win_idx)] = cur_cnt + cost
            rem = max(0, int(math.floor(self.limit - (estimated + cost))))
            hdrs = {
                "RateLimit-Limit": str(self.limit),
                "RateLimit-Remaining": str(rem),
                "RateLimit-Reset": str(max(1, int(math.ceil(reset_s)))),
            }
            return RateLimitDecision(True, self.limit, rem, 0.0, reset_s, hdrs)

        hdrs = {
            "RateLimit-Limit": str(self.limit),
            "RateLimit-Remaining": "0",
            "RateLimit-Reset": str(max(1, int(math.ceil(reset_s)))),
            "Retry-After": str(max(1, int(math.ceil(reset_s)))),
        }
        return RateLimitDecision(False, self.limit, 0, reset_s, reset_s, hdrs)


PRIORITY_THRESHOLDS = {
    "P0": 1.00,  # Never shed below 100% of dynamic limit
    "P1": 0.90,  # Shed above 90% saturation
    "P2": 0.75,  # Shed above 75% saturation
    "P3": 0.55,  # Bulk traffic shed first above 55% saturation
}


class AdaptiveConcurrencyController:
    """AIMD latency-driven concurrency controller with P0-P3 priority load shedding."""

    def __init__(
        self,
        initial_limit: int = 40,
        min_limit: int = 10,
        max_limit: int = 200,
        target_p99_ms: float = 150.0,
        backoff_ratio: float = 0.85,
        additive_inc: int = 2,
    ) -> None:
        if not (1 <= min_limit <= initial_limit <= max_limit):
            raise ValueError("Invalid concurrency limit bounds")
        self.limit = int(initial_limit)
        self.min_limit = int(min_limit)
        self.max_limit = int(max_limit)
        self.target_p99_ms = float(target_p99_ms)
        self.backoff_ratio = float(backoff_ratio)
        self.additive_inc = int(additive_inc)
        self.inflight = 0

    def try_admit(self, priority: str = "P2") -> Dict[str, object]:
        prio = priority.upper()
        if prio not in PRIORITY_THRESHOLDS:
            raise ValueError(f"Unknown priority tier: {priority}")
        cap = max(1, int(math.floor(self.limit * PRIORITY_THRESHOLDS[prio])))
        if self.inflight < cap:
            self.inflight += 1
            return {"admitted": True, "priority": prio, "inflight": self.inflight, "effective_cap": cap, "limit": self.limit}
        return {"admitted": False, "priority": prio, "inflight": self.inflight, "effective_cap": cap, "limit": self.limit}

    def release(self, observed_rtt_ms: float, is_error: bool = False) -> Dict[str, object]:
        self.inflight = max(0, self.inflight - 1)
        prev_limit = self.limit
        if is_error or observed_rtt_ms > self.target_p99_ms:
            self.limit = max(self.min_limit, int(math.floor(self.limit * self.backoff_ratio)))
            action = "MULTIPLICATIVE_DECREASE"
        else:
            self.limit = min(self.max_limit, self.limit + self.additive_inc)
            action = "ADDITIVE_INCREASE"
        return {
            "action": action,
            "prev_limit": prev_limit,
            "new_limit": self.limit,
            "inflight": self.inflight,
        }


def extract_client_ip_safely(xff_header: str, remote_addr: str, trusted_proxy_hops: int) -> str:
    """Safely extract client IP from X-Forwarded-For using right-to-left trusted proxy hop count."""
    if trusted_proxy_hops <= 0 or not xff_header.strip():
        return remote_addr.strip()
    parts = [p.strip() for p in xff_header.split(",") if p.strip()]
    if not parts:
        return remote_addr.strip()
    idx = len(parts) - trusted_proxy_hops
    if idx < 0:
        return parts[0]
    return parts[idx]
