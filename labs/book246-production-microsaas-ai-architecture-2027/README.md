# Production Micro-SaaS AI Architecture 2027 -- Zero-Dependency Python 3.11+ Code Lab

Companion verification suite for **Book246**: *Production Micro-SaaS AI Architecture 2027: Stripe Metering, Zero-Trust MCP & Multi-Tenant Edge Guardrails* by Laabe Studio.

## Architecture Modules

1. `stripe_ai_usage_meter.py`
   - `StripeMeterIngestionBuffer`: Exactly-once Stripe Billing Meter event buffer with canonical SHA-256 payload conflict detection, 35-day past / 5-minute future timestamp validation, tenant aggregation, and JSONL batch export.
   - `StripeWebhookVerifier`: Constant-time HMAC-SHA256 `Stripe-Signature` verifier supporting rolling key rotation (multiple `v1` signatures), replay-window checks, and processed event ID deduplication.
   - `SubscriptionStateMachine`: Monotonic, out-of-order-safe subscription lifecycle projection with configurable `past_due` grace windows.
   - `AtomicCreditLedger`: Thread-safe `Decimal` double-entry prepaid credit ledger with pessimistic reservation holds, exact capture/release settlement, stale-hold expiry, refunds, trial-balance proof, and Stripe meter reconciliation.
   - `GrossMarginGuard`: Real-time per-tenant unit-economics engine protecting target gross margins (>= 75%) via soft throttling, automatic model-tier downgrade, metered overage routing, and hard caps.

2. `zero_trust_mcp_tenant_gateway.py`
   - `CapabilityTokenService`: Short-lived HMAC-SHA256 scoped capability token issuer, verifier, and revocation registry.
   - `ToolSchemaRegistry`: Canonical SHA-256 tool-schema pinning to stop MCP rug-pull mutations plus strict JSON Schema parameter validation.
   - `TenantNamespaceEnforcer`: Cross-tenant namespace prefix verification, URL-decoded path-traversal blocking, and allowlist-validated PostgreSQL RLS `SET LOCAL` context generation.
   - `SSRFEgressValidator`: Strict outbound HTTPS URL validation blocking cloud metadata hosts, private/loopback/link-local IPv4/IPv6 CIDRs, DNS rebinding IPs, embedded credentials, and non-standard ports.
   - `IndirectPromptInjectionScanner` & `ZeroTrustMCPGateway`: Deterministic prompt-injection and tool-escalation scanner with full **OASIS SARIF 2.1.0** audit export.

3. `edge_tenant_guardrail_engine.py`
   - `EdgeTokenBucketLimiter`: Dual-layer (request-rate and token-throughput) per-tenant edge limiter.
   - `TenantConcurrencyBulkhead`: Per-tenant and cluster-wide in-flight concurrency isolation with automatic lease expiry.
   - `TenantBudgetCircuitBreaker`: Rolling-window USD and token burn circuit breaker (`CLOSED` -> `OPEN` -> `HALF_OPEN`) stopping scrapers and recursive agent drain.
   - `StreamingPIIRedactor`: Low-TTFT chunk-by-chunk SSE redactor with sliding lookback tail buffer, Luhn-validated payment card detection, and zero-PII salted SHA-256 audit logs.
   - `TenantScopedCache`: HMAC-bound tenant-isolated prompt/semantic cache preventing cross-tenant cache poisoning and integrity tampering.
   - `MultiProviderFailoverRouter` & `EdgeGuardrailPipeline`: Cost- and latency-aware upstream failover router integrated into a single correlated admission pipeline.

## Quick Verification (Zero External Packages, Zero Bytecode)

Run the full 215-test suite on Python 3.11+:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

Expected output:

- `Ran 215 tests in <0.1s`
- `OK`
- Zero `__pycache__` or `.pyc` artifacts created.
- Zero hardcoded production keys or external network calls.

## Companion Production Kits & Open-Source Repository

- Open-source book labs repository: `https://github.com/laabe-studio/laabe-studio-devsecops-book-labs`
- **LS-149 ($119)**: *Production Micro-SaaS AI Architecture Blueprint & Starter Kit -- Stripe Metering, Zero-Trust MCP & Edge Guardrails*
- **LS-146 ($29)**: *MCP Zero-Trust Gateway & Token Budget FinOps Pro Suite*
