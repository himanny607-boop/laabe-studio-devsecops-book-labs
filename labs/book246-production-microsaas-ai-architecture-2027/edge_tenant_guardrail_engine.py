"""Multi-Tenant Edge Guardrail Engine: Token-Bucket Rate Limiter, Concurrency
Bulkhead, Per-Tenant USD/Token Circuit Breaker, Streaming PII Redactor,
Tenant-Scoped Prompt Cache, and Multi-Provider Failover Router.

Zero-dependency Python 3.11+ reference implementation for Book246:
Production Micro-SaaS AI Architecture 2027.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from decimal import Decimal, ROUND_HALF_UP
from enum import Enum
import hashlib
import hmac
import re
import threading
import time
from typing import Any


D_ZERO = Decimal("0")
D_HUNDRED = Decimal("100")


@dataclass(frozen=True)
class RateLimitDecision:
    """Decision returned by the per-tenant edge token-bucket limiter."""

    allowed: bool
    remaining_tokens: float
    retry_after_sec: float
    limit_type: str


@dataclass
class _Bucket:
    tokens: float
    last_refill: float


class EdgeTokenBucketLimiter:
    """Dual-layer (request-rate + token-throughput) edge token-bucket limiter."""

    def __init__(
        self,
        req_capacity: float = 20.0,
        req_refill_per_sec: float = 5.0,
        tok_capacity: float = 60000.0,
        tok_refill_per_sec: float = 1000.0,
        clock_fn: Any | None = None,
    ) -> None:
        self._req_cap = float(req_capacity)
        self._req_rate = float(req_refill_per_sec)
        self._tok_cap = float(tok_capacity)
        self._tok_rate = float(tok_refill_per_sec)
        self._clock = clock_fn or time.monotonic
        self._lock = threading.RLock()
        self._req_buckets: dict[str, _Bucket] = {}
        self._tok_buckets: dict[str, _Bucket] = {}

    def _refill(self, bucket: _Bucket, cap: float, rate: float, now: float) -> None:
        elapsed = max(0.0, now - bucket.last_refill)
        bucket.tokens = min(cap, bucket.tokens + elapsed * rate)
        bucket.last_refill = now

    def check_and_consume(
        self, tenant_id: str, estimated_tokens: int = 1000
    ) -> RateLimitDecision:
        if estimated_tokens < 0:
            raise ValueError("estimated_tokens must be non-negative")
        now = float(self._clock())
        with self._lock:
            rb = self._req_buckets.setdefault(tenant_id, _Bucket(self._req_cap, now))
            tb = self._tok_buckets.setdefault(tenant_id, _Bucket(self._tok_cap, now))
            self._refill(rb, self._req_cap, self._req_rate, now)
            self._refill(tb, self._tok_cap, self._tok_rate, now)

            if rb.tokens < 1.0:
                retry = (1.0 - rb.tokens) / max(self._req_rate, 1e-9)
                return RateLimitDecision(False, rb.tokens, round(retry, 3), "request_rate")

            if tb.tokens < float(estimated_tokens):
                retry = (float(estimated_tokens) - tb.tokens) / max(self._tok_rate, 1e-9)
                return RateLimitDecision(False, tb.tokens, round(retry, 3), "token_throughput")

            rb.tokens -= 1.0
            tb.tokens -= float(estimated_tokens)
            return RateLimitDecision(True, round(tb.tokens, 2), 0.0, "ok")


@dataclass(frozen=True)
class BulkheadLease:
    """Active concurrency lease granted to a tenant request."""

    lease_id: str
    tenant_id: str
    acquired_at: float
    expires_at: float


class TenantConcurrencyBulkhead:
    """Isolates in-flight LLM streams per tenant to eliminate noisy-neighbor starvation."""

    def __init__(
        self,
        max_per_tenant: int = 5,
        max_global: int = 100,
        lease_ttl_sec: float = 60.0,
        clock_fn: Any | None = None,
    ) -> None:
        self._max_per_tenant = max_per_tenant
        self._max_global = max_global
        self._lease_ttl = lease_ttl_sec
        self._clock = clock_fn or time.monotonic
        self._lock = threading.RLock()
        self._leases: dict[str, BulkheadLease] = {}
        self._seq = 0

    def _evict_expired(self, now: float) -> None:
        stale = [lid for lid, lease in self._leases.items() if now >= lease.expires_at]
        for lid in stale:
            del self._leases[lid]

    def acquire(self, tenant_id: str) -> tuple[bool, BulkheadLease | None, str]:
        now = float(self._clock())
        with self._lock:
            self._evict_expired(now)
            if len(self._leases) >= self._max_global:
                return False, None, "global_bulkhead_full"
            tenant_active = sum(1 for l in self._leases.values() if l.tenant_id == tenant_id)
            if tenant_active >= self._max_per_tenant:
                return False, None, "tenant_bulkhead_full"
            self._seq += 1
            lease = BulkheadLease(
                lease_id=f"bh_{self._seq:08d}",
                tenant_id=tenant_id,
                acquired_at=now,
                expires_at=now + self._lease_ttl,
            )
            self._leases[lease.lease_id] = lease
            return True, lease, "acquired"

    def release(self, lease_id: str) -> bool:
        with self._lock:
            return self._leases.pop(lease_id, None) is not None

    def active_count(self, tenant_id: str | None = None) -> int:
        now = float(self._clock())
        with self._lock:
            self._evict_expired(now)
            if tenant_id is None:
                return len(self._leases)
            return sum(1 for l in self._leases.values() if l.tenant_id == tenant_id)


class CircuitState(str, Enum):
    """Per-tenant USD/Token budget circuit breaker state."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True)
class BudgetCircuitDecision:
    """Decision returned by the per-tenant USD & token circuit breaker."""

    allowed: bool
    state: CircuitState
    window_spend_usd: Decimal
    window_tokens: int
    budget_usd: Decimal
    utilization_pct: Decimal
    reason: str


@dataclass
class _TenantCircuitTrack:
    state: CircuitState = CircuitState.CLOSED
    opened_at: float = 0.0
    half_open_probe_in_flight: bool = False
    events: deque[tuple[float, Decimal, int]] = field(default_factory=deque)


class TenantBudgetCircuitBreaker:
    """Rolling-window per-tenant USD and token spend circuit breaker.

    Stops credential stuffing, free-tier scraping, and recursive agent retry loops
    at the edge before upstream provider bills compound.
    """

    def __init__(
        self,
        window_seconds: float = 3600.0,
        cooldown_seconds: float = 300.0,
        clock_fn: Any | None = None,
    ) -> None:
        self._window = float(window_seconds)
        self._cooldown = float(cooldown_seconds)
        self._clock = clock_fn or time.monotonic
        self._lock = threading.RLock()
        self._tracks: dict[str, _TenantCircuitTrack] = {}
        self._budgets_usd: dict[str, Decimal] = {}
        self._budgets_tokens: dict[str, int] = {}

    def set_tenant_limits(
        self, tenant_id: str, max_usd_per_window: Decimal, max_tokens_per_window: int
    ) -> None:
        with self._lock:
            self._budgets_usd[tenant_id] = Decimal(max_usd_per_window)
            self._budgets_tokens[tenant_id] = int(max_tokens_per_window)

    def _prune(self, track: _TenantCircuitTrack, now: float) -> tuple[Decimal, int]:
        cutoff = now - self._window
        while track.events and track.events[0][0] < cutoff:
            track.events.popleft()
        spend = sum((ev[1] for ev in track.events), D_ZERO)
        toks = sum(ev[2] for ev in track.events)
        return spend, toks

    def allow_request(
        self,
        tenant_id: str,
        projected_usd: Decimal = D_ZERO,
        projected_tokens: int = 0,
    ) -> BudgetCircuitDecision:
        now = float(self._clock())
        with self._lock:
            budget_usd = self._budgets_usd.get(tenant_id, Decimal("5.00"))
            budget_toks = self._budgets_tokens.get(tenant_id, 500_000)
            track = self._tracks.setdefault(tenant_id, _TenantCircuitTrack())
            spend, toks = self._prune(track, now)
            util = (
                (spend / budget_usd * D_HUNDRED).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                if budget_usd > D_ZERO
                else D_HUNDRED
            )

            if track.state == CircuitState.OPEN:
                if now - track.opened_at < self._cooldown:
                    return BudgetCircuitDecision(
                        False, CircuitState.OPEN, spend, toks, budget_usd, util, "circuit_open_cooldown"
                    )
                # Transition to HALF_OPEN for a single probe request.
                track.state = CircuitState.HALF_OPEN
                track.half_open_probe_in_flight = True
                return BudgetCircuitDecision(
                    True, CircuitState.HALF_OPEN, spend, toks, budget_usd, util, "half_open_probe"
                )

            if track.state == CircuitState.HALF_OPEN:
                if track.half_open_probe_in_flight:
                    return BudgetCircuitDecision(
                        False, CircuitState.HALF_OPEN, spend, toks, budget_usd, util, "half_open_probe_busy"
                    )
                track.half_open_probe_in_flight = True
                return BudgetCircuitDecision(
                    True, CircuitState.HALF_OPEN, spend, toks, budget_usd, util, "half_open_probe"
                )

            if spend + Decimal(projected_usd) > budget_usd:
                track.state = CircuitState.OPEN
                track.opened_at = now
                return BudgetCircuitDecision(
                    False, CircuitState.OPEN, spend, toks, budget_usd, util, "usd_budget_tripped"
                )

            if toks + projected_tokens > budget_toks:
                track.state = CircuitState.OPEN
                track.opened_at = now
                return BudgetCircuitDecision(
                    False, CircuitState.OPEN, spend, toks, budget_usd, util, "token_budget_tripped"
                )

            return BudgetCircuitDecision(
                True, CircuitState.CLOSED, spend, toks, budget_usd, util, "within_window_budget"
            )

    def record_usage(
        self, tenant_id: str, actual_usd: Decimal, actual_tokens: int, probe_healthy: bool = True
    ) -> CircuitState:
        now = float(self._clock())
        with self._lock:
            budget_usd = self._budgets_usd.get(tenant_id, Decimal("5.00"))
            budget_toks = self._budgets_tokens.get(tenant_id, 500_000)
            track = self._tracks.setdefault(tenant_id, _TenantCircuitTrack())
            track.events.append((now, Decimal(actual_usd), int(actual_tokens)))
            spend, toks = self._prune(track, now)

            if track.state == CircuitState.HALF_OPEN:
                track.half_open_probe_in_flight = False
                if probe_healthy and spend <= budget_usd and toks <= budget_toks:
                    track.state = CircuitState.CLOSED
                else:
                    track.state = CircuitState.OPEN
                    track.opened_at = now
                return track.state

            if spend > budget_usd or toks > budget_toks:
                track.state = CircuitState.OPEN
                track.opened_at = now
            return track.state


@dataclass(frozen=True)
class RedactionAuditEntry:
    """Zero-PII compliance record storing only salted SHA-256 hash of masked value."""

    category: str
    replacement: str
    salted_sha256: str


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class StreamingPIIRedactor:
    """Low-TTFT streaming PII and secret redactor with cross-chunk lookback window.

    Holds back only a tiny configurable tail buffer (default 40 characters) so tokens
    spanning SSE chunk boundaries are accurately redacted without delaying first bytes.
    """

    EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
    PHONE_RE = re.compile(r"(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")
    CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
    TOKEN_RE = re.compile(r"\b(?:api_tok|bearer_tok|mcp_key)_[A-Za-z0-9]{16,64}\b")
    IPV4_RE = re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
    )

    def __init__(
        self,
        tenant_salt: str = "default-audit-salt",
        tail_window: int = 40,
        redact_ipv4: bool = False,
    ) -> None:
        self._salt = tenant_salt.encode("utf-8")
        self._tail_window = max(16, int(tail_window))
        self._redact_ipv4 = redact_ipv4
        self._buffer = ""
        self._audit_log: list[RedactionAuditEntry] = []

    def _hash_value(self, category: str, value: str) -> str:
        return hmac.new(
            self._salt, f"{category}:{value}".encode("utf-8"), hashlib.sha256
        ).hexdigest()[:24]

    def _apply_redactions(self, text: str) -> str:
        def _sub(category: str, tag: str):
            def _repl(match: re.Match[str]) -> str:
                raw = match.group(0)
                if category == "CREDIT_CARD":
                    digits = re.sub(r"[ -]", "", raw)
                    if not _luhn_valid(digits):
                        return raw
                self._audit_log.append(
                    RedactionAuditEntry(category, tag, self._hash_value(category, raw))
                )
                return tag

            return _repl

        out = self.TOKEN_RE.sub(_sub("SECRET_TOKEN", "[REDACTED_TOKEN]"), text)
        out = self.EMAIL_RE.sub(_sub("EMAIL", "[REDACTED_EMAIL]"), out)
        out = self.SSN_RE.sub(_sub("SSN", "[REDACTED_SSN]"), out)
        out = self.CARD_RE.sub(_sub("CREDIT_CARD", "[REDACTED_CARD]"), out)
        out = self.PHONE_RE.sub(_sub("PHONE", "[REDACTED_PHONE]"), out)
        if self._redact_ipv4:
            out = self.IPV4_RE.sub(_sub("IPV4", "[REDACTED_IP]"), out)
        return out

    def feed(self, chunk: str) -> str:
        """Process one streamed chunk and emit safe prefix immediately."""
        if not chunk:
            return ""
        self._buffer += chunk
        if len(self._buffer) <= self._tail_window:
            return ""
        # Redact the full buffer before splitting so matches straddling the boundary are masked.
        redacted = self._apply_redactions(self._buffer)
        if len(redacted) <= self._tail_window:
            self._buffer = redacted
            return ""
        split_at = len(redacted) - self._tail_window
        # Avoid splitting inside a [REDACTED_*] placeholder token.
        last_open = redacted.rfind("[", 0, split_at)
        last_close = redacted.rfind("]", 0, split_at)
        if last_open > last_close:
            split_at = last_open
        emit = redacted[:split_at]
        self._buffer = redacted[split_at:]
        return emit

    def flush(self) -> str:
        """Flush remaining tail buffer when the SSE stream terminates."""
        if not self._buffer:
            return ""
        out = self._apply_redactions(self._buffer)
        self._buffer = ""
        return out

    def audit_log(self) -> list[RedactionAuditEntry]:
        return list(self._audit_log)


@dataclass(frozen=True)
class CacheEntry:
    """Tenant-isolated cached prompt or semantic completion entry."""

    cache_key: str
    tenant_id: str
    policy_version: str
    model_id: str
    value: str
    created_at: float
    expires_at: float
    integrity_tag: str


class TenantScopedCache:
    """Cryptographically tenant-bound cache that prevents cross-tenant cache poisoning."""

    def __init__(
        self,
        hmac_secret: str,
        max_entries: int = 1024,
        default_ttl_sec: float = 300.0,
        clock_fn: Any | None = None,
    ) -> None:
        if not hmac_secret or len(hmac_secret) < 16:
            raise ValueError("hmac_secret must be at least 16 characters")
        self._secret = hmac_secret.encode("utf-8")
        self._max_entries = max_entries
        self._default_ttl = float(default_ttl_sec)
        self._clock = clock_fn or time.monotonic
        self._lock = threading.RLock()
        self._store: OrderedDict[str, CacheEntry] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.poison_blocks = 0

    def derive_key(
        self,
        tenant_id: str,
        policy_version: str,
        model_id: str,
        role_scope: str,
        normalized_prompt: str,
    ) -> str:
        if not tenant_id:
            raise ValueError("tenant_id is required for cache key derivation")
        material = "|".join(
            [
                f"tid={tenant_id}",
                f"pv={policy_version}",
                f"mod={model_id}",
                f"role={role_scope}",
                f"p={hashlib.sha256(normalized_prompt.encode('utf-8')).hexdigest()}",
            ]
        ).encode("utf-8")
        digest = hmac.new(self._secret, material, hashlib.sha256).hexdigest()
        return f"tcache:{tenant_id}:{digest}"

    def _compute_tag(
        self, cache_key: str, tenant_id: str, policy_version: str, model_id: str, value: str
    ) -> str:
        msg = f"{cache_key}|{tenant_id}|{policy_version}|{model_id}|{value}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def put(
        self,
        tenant_id: str,
        policy_version: str,
        model_id: str,
        role_scope: str,
        normalized_prompt: str,
        value: str,
        ttl_sec: float | None = None,
    ) -> str:
        now = float(self._clock())
        key = self.derive_key(tenant_id, policy_version, model_id, role_scope, normalized_prompt)
        tag = self._compute_tag(key, tenant_id, policy_version, model_id, value)
        entry = CacheEntry(
            cache_key=key,
            tenant_id=tenant_id,
            policy_version=policy_version,
            model_id=model_id,
            value=value,
            created_at=now,
            expires_at=now + float(ttl_sec if ttl_sec is not None else self._default_ttl),
            integrity_tag=tag,
        )
        with self._lock:
            self._store[key] = entry
            self._store.move_to_end(key)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)
        return key

    def get(
        self,
        caller_tenant_id: str,
        policy_version: str,
        model_id: str,
        role_scope: str,
        normalized_prompt: str,
        explicit_key: str | None = None,
    ) -> tuple[bool, str | None, str]:
        now = float(self._clock())
        key = explicit_key or self.derive_key(
            caller_tenant_id, policy_version, model_id, role_scope, normalized_prompt
        )
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self.misses += 1
                return False, None, "cache_miss"
            if now >= entry.expires_at:
                del self._store[key]
                self.misses += 1
                return False, None, "cache_expired"
            if entry.tenant_id != caller_tenant_id:
                self.poison_blocks += 1
                return False, None, "cross_tenant_cache_blocked"
            expected_tag = self._compute_tag(
                entry.cache_key, entry.tenant_id, entry.policy_version, entry.model_id, entry.value
            )
            if not hmac.compare_digest(expected_tag, entry.integrity_tag):
                del self._store[key]
                self.poison_blocks += 1
                return False, None, "cache_integrity_tamper_detected"
            self._store.move_to_end(key)
            self.hits += 1
            return True, entry.value, "cache_hit"

    def invalidate_tenant(self, tenant_id: str) -> int:
        with self._lock:
            keys = [k for k, v in self._store.items() if v.tenant_id == tenant_id]
            for k in keys:
                del self._store[k]
            return len(keys)


@dataclass
class ProviderEndpoint:
    """Upstream LLM provider health and cost metadata."""

    provider_id: str
    model_id: str
    tier: str  # frontier, standard, economy
    cost_per_1k_tokens_usd: Decimal
    consecutive_failures: int = 0
    tripped_until: float = 0.0
    avg_ttft_ms: float = 250.0


class MultiProviderFailoverRouter:
    """Deterministic multi-provider failover and margin-aware model degradation router."""

    def __init__(
        self,
        endpoints: list[ProviderEndpoint],
        failure_threshold: int = 3,
        cooldown_sec: float = 60.0,
        max_ttft_ms: float = 1800.0,
        clock_fn: Any | None = None,
    ) -> None:
        self._endpoints = list(endpoints)
        self._failure_threshold = failure_threshold
        self._cooldown = float(cooldown_sec)
        self._max_ttft_ms = float(max_ttft_ms)
        self._clock = clock_fn or time.monotonic
        self._lock = threading.RLock()

    def record_failure(self, provider_id: str) -> None:
        now = float(self._clock())
        with self._lock:
            for ep in self._endpoints:
                if ep.provider_id == provider_id:
                    ep.consecutive_failures += 1
                    if ep.consecutive_failures >= self._failure_threshold:
                        ep.tripped_until = now + self._cooldown

    def record_success(self, provider_id: str, ttft_ms: float) -> None:
        with self._lock:
            for ep in self._endpoints:
                if ep.provider_id == provider_id:
                    ep.consecutive_failures = 0
                    ep.tripped_until = 0.0
                    ep.avg_ttft_ms = round(ep.avg_ttft_ms * 0.7 + ttft_ms * 0.3, 2)

    def select_endpoint(self, requested_tier: str = "standard") -> ProviderEndpoint | None:
        now = float(self._clock())
        tier_order = {
            "frontier": ["frontier", "standard", "economy"],
            "standard": ["standard", "economy", "frontier"],
            "economy": ["economy", "standard"],
        }.get(requested_tier, ["standard", "economy"])

        with self._lock:
            for tier in tier_order:
                candidates = [
                    ep
                    for ep in self._endpoints
                    if ep.tier == tier
                    and now >= ep.tripped_until
                    and ep.avg_ttft_ms <= self._max_ttft_ms
                ]
                if candidates:
                    candidates.sort(key=lambda e: (e.cost_per_1k_tokens_usd, e.avg_ttft_ms))
                    return candidates[0]
            # Last resort: return any untripped endpoint even if latency is elevated.
            fallback = [ep for ep in self._endpoints if now >= ep.tripped_until]
            if fallback:
                fallback.sort(key=lambda e: e.avg_ttft_ms)
                return fallback[0]
            return None


@dataclass(frozen=True)
class EdgePipelineVerdict:
    """Correlated ingress verdict produced by EdgeGuardrailPipeline."""

    allowed: bool
    trace_id: str
    tenant_id: str
    reason: str
    cache_hit: bool = False
    cached_response: str | None = None
    selected_provider: str | None = None
    selected_model: str | None = None
    lease_id: str | None = None


class EdgeGuardrailPipeline:
    """Unified edge admission controller combining rate limit, bulkhead, budget breaker,
    tenant-scoped cache, and failover provider selection with trace correlation.
    """

    def __init__(
        self,
        rate_limiter: EdgeTokenBucketLimiter,
        bulkhead: TenantConcurrencyBulkhead,
        budget_breaker: TenantBudgetCircuitBreaker,
        cache: TenantScopedCache,
        router: MultiProviderFailoverRouter,
    ) -> None:
        self._limiter = rate_limiter
        self._bulkhead = bulkhead
        self._breaker = budget_breaker
        self._cache = cache
        self._router = router

    def admit_request(
        self,
        tenant_id: str,
        trace_id: str,
        policy_version: str,
        role_scope: str,
        normalized_prompt: str,
        requested_tier: str = "standard",
        estimated_tokens: int = 1000,
        estimated_usd: Decimal = Decimal("0.01"),
    ) -> EdgePipelineVerdict:
        rl = self._limiter.check_and_consume(tenant_id, estimated_tokens=estimated_tokens)
        if not rl.allowed:
            return EdgePipelineVerdict(
                False, trace_id, tenant_id, f"rate_limited:{rl.limit_type}"
            )

        cb = self._breaker.allow_request(
            tenant_id, projected_usd=estimated_usd, projected_tokens=estimated_tokens
        )
        if not cb.allowed:
            return EdgePipelineVerdict(
                False, trace_id, tenant_id, f"budget_circuit:{cb.reason}"
            )

        selected = self._router.select_endpoint(requested_tier=requested_tier)
        if selected is None:
            return EdgePipelineVerdict(
                False, trace_id, tenant_id, "all_upstream_providers_unavailable"
            )

        hit, val, _ = self._cache.get(
            caller_tenant_id=tenant_id,
            policy_version=policy_version,
            model_id=selected.model_id,
            role_scope=role_scope,
            normalized_prompt=normalized_prompt,
        )
        if hit:
            return EdgePipelineVerdict(
                True,
                trace_id,
                tenant_id,
                "served_from_tenant_cache",
                cache_hit=True,
                cached_response=val,
                selected_provider=selected.provider_id,
                selected_model=selected.model_id,
            )

        ok_bh, lease, bh_reason = self._bulkhead.acquire(tenant_id)
        if not ok_bh or lease is None:
            return EdgePipelineVerdict(False, trace_id, tenant_id, f"bulkhead:{bh_reason}")

        return EdgePipelineVerdict(
            True,
            trace_id,
            tenant_id,
            "admitted_to_upstream",
            cache_hit=False,
            selected_provider=selected.provider_id,
            selected_model=selected.model_id,
            lease_id=lease.lease_id,
        )
