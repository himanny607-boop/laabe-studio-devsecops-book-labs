# Book287 Companion Code Lab -- 2027 Edge Serverless Engineering: Cloudflare Workers, D1 & Zero-Latency WAF

> **Book:** *2027 Edge Serverless Engineering: Cloudflare Workers, D1 & Zero-Latency WAF* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `280` Independent Unit Tests (`100% PASS`)
> **Turnkey Pro Upgrade:** **`LS-181 ($24)`** -> https://laabe-studio.pages.dev/

## Modules Included

1. **`edge_serverless_waf_auditor.py`** -- 18-rule deterministic static auditor (`EDG001`–`EDG018`) inspecting `wrangler.toml`, Workers runtime baselines (`compatibility_date >= 2025-01-01`), hardcoded `[vars]` secrets, parameterized D1 SQL, CPU/body Economic-DoS caps, origin HMAC/mTLS verification, wildcard CORS + credentials, edge rate limits, HTTPS/HSTS, CSP/nosniff/X-Frame headers, auth-route `Cache-Control: private, no-store`, idempotent D1 batches, D1 causal session bookmarks, outbound SSRF allowlists, mutation bot/Turnstile/JWT gates, Queue DLQ + `max_retries`, bounded D1 `LIMIT` queries, PII-redacted JSON telemetry, and disabled production `workers_dev`. Exports JSON scorecards and OASIS **SARIF 2.1.0**.
2. **`d1_edge_consistency_and_router.py`** -- Consistent-hash jurisdiction-pinned `JurisdictionD1ShardRouter` (`eu`/`us`/`apac`), monotonic `D1SessionBookmarkManager` for causal Read-Your-Own-Writes (RYOW) consistency with replica-lag fallback, live stdlib `sqlite3` `SQLiteD1QueryGuard` (SQL linter + `STRICT` schema + idempotent `ON CONFLICT` / HTTP 422 batch writes), and RFC 9111 `EdgeCacheSWRPlanner` with private-header leak protection.
3. **`zero_latency_waf_and_finops_engine.py`** -- Constant-time HMAC-SHA256 origin signing & 300s replay verifier, `EdgeSSRFGuard` blocking RFC 1918/loopback/IPv6 ULA/IMDS (`169.254.169.254`), `ZeroLatencyWAFEngine` (IP CIDR, geo, body cap, path traversal, SQLi, XSS, bot-score/Turnstile), `EdgeTokenBucketLimiter`, `WorkersD1FinOpsCalculator` with soft/hard budget circuit breakers, and tamper-evident HMAC-SHA256 `EdgeAuditChain`.
4. **`test_edge_serverless_lab_suite.py`** -- `280` zero-dependency `unittest` verification cases covering all 18 rules, SARIF 2.1.0 output, D1 sharding/bookmarks/live SQLite batches, SWR cache planning, WAF/SSRF/HMAC/rate-limiting, FinOps budgets, and audit chain integrity.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
