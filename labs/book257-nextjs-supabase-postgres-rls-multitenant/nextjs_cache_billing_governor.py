#!/usr/bin/env python3
"""
Book257 Zero-Dependency Lab — Module 3:
Next.js App Router RSC Cache Isolation Guard, Server Action Idempotency / Rate Limiter,
and 2027 Supabase + Vercel Multi-Tenant FinOps Circuit Breaker.

Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
from collections import deque
from dataclasses import dataclass
from typing import Any


def build_tenant_cache_key(tenant_id: str, namespace: str, resource_id: str, version: str = "v1") -> tuple[str, list[str]]:
    if not tenant_id or ":" in tenant_id or "/" in tenant_id or " " in tenant_id:
        raise ValueError("Invalid tenant_id for cache key")
    if not namespace or not resource_id:
        raise ValueError("namespace and resource_id are required")
    key = f"t:{tenant_id}:ns:{namespace}:id:{resource_id}:{version}"
    tags = [f"tenant:{tenant_id}", f"tenant:{tenant_id}:{namespace}"]
    return key, tags


def validate_rsc_cache_entry(
    *,
    cache_key: str,
    tags: list[str],
    expected_tenant_id: str,
    cache_control_header: str,
    contains_pii: bool = True,
) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if f"t:{expected_tenant_id}:" not in cache_key:
        errors.append(f"Cache key `{cache_key}` missing tenant isolation prefix `t:{expected_tenant_id}:`")
    if f"tenant:{expected_tenant_id}" not in tags:
        errors.append(f"Cache tags missing `tenant:{expected_tenant_id}` for scoped revalidation")
    cc = cache_control_header.lower()
    if contains_pii:
        if "public" in cc or "s-maxage" in cc:
            errors.append("Shared CDN caching (`public`/`s-maxage`) forbidden for tenant PII response")
        if "private" not in cc or "no-store" not in cc:
            errors.append("Tenant-private response must enforce `Cache-Control: private, no-store`")
    return len(errors) == 0, errors


def verify_stripe_webhook_signature(
    payload: bytes,
    sig_header: str,
    webhook_secret: str,
    *,
    now_epoch: int,
    tolerance_seconds: int = 300,
) -> tuple[bool, str]:
    """Pure-Python Stripe webhook HMAC-SHA256 verifier with replay window protection."""
    parts: dict[str, list[str]] = {}
    for seg in sig_header.split(","):
        if "=" in seg:
            k, v = seg.strip().split("=", 1)
            parts.setdefault(k, []).append(v)
    if "t" not in parts or "v1" not in parts:
        return False, "Missing timestamp or v1 signature"
    try:
        ts = int(parts["t"][0])
    except ValueError:
        return False, "Invalid signature timestamp"
    if abs(now_epoch - ts) > tolerance_seconds:
        return False, "Webhook timestamp outside replay tolerance window"

    signed_payload = f"{ts}.".encode("ascii") + payload
    expected = hmac.new(webhook_secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    for cand in parts["v1"]:
        if hmac.compare_digest(cand, expected):
            return True, "OK"
    return False, "Signature mismatch"


class TenantSlidingWindowLimiter:
    """Per-tenant Server Action sliding-window rate limiter + idempotency deduplicator."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        if max_requests < 1 or window_seconds < 1:
            raise ValueError("max_requests and window_seconds must be positive")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[int]] = {}
        self._idempotency: dict[tuple[str, str], dict[str, Any]] = {}

    def allow_request(self, tenant_id: str, now_epoch: int) -> tuple[bool, int]:
        q = self._hits.setdefault(tenant_id, deque())
        cutoff = now_epoch - self.window_seconds
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= self.max_requests:
            retry_after = max(1, (q[0] + self.window_seconds) - now_epoch)
            return False, retry_after
        q.append(now_epoch)
        return True, 0

    def execute_idempotent(self, tenant_id: str, idempotency_key: str, result_payload: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        k = (tenant_id, idempotency_key)
        if k in self._idempotency:
            return True, self._idempotency[k]
        self._idempotency[k] = dict(result_payload)
        return False, self._idempotency[k]


@dataclass(frozen=True)
class MultiTenantFinOpsInput:
    supabase_compute_usd: float = 25.0
    db_egress_gb: float = 0.0
    mau_count: int = 10_000
    vercel_function_gb_hrs: float = 100.0
    vercel_edge_millions: float = 5.0
    realtime_messages_millions: float = 2.0
    active_pg_connections: int = 40
    pool_max_connections: int = 200
    monthly_budget_usd: float = 300.0


def evaluate_saas_finops_governor(inp: MultiTenantFinOpsInput) -> dict[str, Any]:
    if inp.monthly_budget_usd <= 0 or inp.pool_max_connections <= 0:
        raise ValueError("Budget and pool_max_connections must be positive")
    if min(
        inp.supabase_compute_usd,
        inp.db_egress_gb,
        inp.mau_count,
        inp.vercel_function_gb_hrs,
        inp.vercel_edge_millions,
        inp.realtime_messages_millions,
        inp.active_pg_connections,
    ) < 0:
        raise ValueError("FinOps usage metrics cannot be negative")

    # 2027 Pro baseline unit rates (overage above included allowances)
    egress_overage_gb = max(0.0, inp.db_egress_gb - 250.0)
    mau_overage = max(0, inp.mau_count - 100_000)
    fn_overage_gbh = max(0.0, inp.vercel_function_gb_hrs - 1000.0)
    edge_overage_m = max(0.0, inp.vercel_edge_millions - 10.0)
    rt_overage_m = max(0.0, inp.realtime_messages_millions - 5.0)

    supabase_usd = inp.supabase_compute_usd + egress_overage_gb * 0.09 + mau_overage * 0.00325 + rt_overage_m * 2.50
    vercel_usd = 20.0 + fn_overage_gbh * 0.18 + edge_overage_m * 2.00
    total_usd = round(supabase_usd + vercel_usd, 4)
    budget_ratio = total_usd / inp.monthly_budget_usd
    pool_ratio = inp.active_pg_connections / inp.pool_max_connections

    if budget_ratio >= 1.0 or pool_ratio >= 0.95:
        state = "CIRCUIT_OPEN"
        action = "Shed non-essential analytics/Realtime jobs, enforce strict per-tenant rate limits, alert SRE."
    elif budget_ratio >= 0.80 or pool_ratio >= 0.80:
        state = "THROTTLE"
        action = "Tighten free-tier quotas, audit unindexed RLS seq-scans, verify PgBouncer transaction pooling."
    else:
        state = "NORMAL"
        action = "Multi-tenant SaaS compute, pool, and egress healthy within 2027 unit-economics guardrails."

    return {
        "supabase_usd": round(supabase_usd, 4),
        "vercel_usd": round(vercel_usd, 4),
        "total_usd": total_usd,
        "budget_usd": inp.monthly_budget_usd,
        "budget_utilization_pct": round(budget_ratio * 100.0, 2),
        "pool_utilization_pct": round(pool_ratio * 100.0, 2),
        "circuit_state": state,
        "recommended_action": action,
    }
