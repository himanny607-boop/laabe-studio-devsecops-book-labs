# Book 332 Companion Lab (Lab #119) -- 2027 Production API Gateway, Adaptive Rate-Limiting & Quota Engineering

Zero-dependency Python 3.11+ MIT-licensed reliability and security engineering lab accompanying **Book 332** (*2027 Production API Gateway, Adaptive Rate-Limiting & Quota Engineering*) and commercial pro kit **`LS-214 ($24)`**.

## Modules Included

1. **`api_gateway_ratelimit_auditor.py`** -- 18 deterministic audit rules (`APG001`-`APG018`) covering public route rate-limit enforcement, fixed-window 2x boundary-burst elimination, burst-to-sustained ratio ceilings, spoofable `X-Forwarded-For` vs. verified tenant/API-key identity keying, multi-tenant noisy-neighbor isolation (`<= 40%` pool share), cost-weighted GraphQL/LLM/search/export accounting, AIMD/Vegas adaptive concurrency & p99 load shedding, P0-P3 priority queueing, RFC `Retry-After` + IETF `RateLimit-*` headers, sensitive-route store outage failover (`fail_closed` / `local_fallback`), atomic Lua/CAS distributed counters, upstream timeout/retry-budget/circuit-breaker guardrails, payload/header size caps, auth/OTP brute-force ceilings (`<= 10 req/min`), full-jitter retry-storm defense, billing quota soft-warn/hard-cap/idempotency, 24h shadow-mode canary validation, and HMAC-SHA256 audit ledger integrity with native **OASIS SARIF 2.1.0** export.
2. **`adaptive_ratelimit_algorithms_engine.py`** -- Pure stdlib deterministic `TokenBucketLimiter` (cost-weighted + IETF headers), `GcraLimiter` (virtual-scheduling zero-edge-spike meter), `SlidingWindowCounterLimiter`, `AdaptiveConcurrencyController` (AIMD latency feedback + P0-P3 priority load shedding), and right-to-left `extract_client_ip_safely`.
3. **`multi_tenant_quota_and_gateway_ledger.py`** -- Hierarchical `MultiTenantQuotaManager` (fair-share ceiling, idempotency deduplication, shadow-mode dry-run diffing, store outage failover) and tamper-evident HMAC-SHA256 `GatewayAuditLedger`.
4. **`test_api_gateway_ratelimit_lab_suite.py`** -- **420 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-214 ($24)`** (*Production API Gateway, Adaptive Rate-Limiting & Quota Engineering Kit*) at https://laabe-studio.pages.dev/ for extended production CLI rule packs, TypeScript/Python gateway middleware starters, an interactive offline HTML workbench, and multi-seat commercial licensing.
