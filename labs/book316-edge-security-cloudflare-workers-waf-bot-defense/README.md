# Book 316 (Lab #111) — 2027 Edge Security Engineering: Cloudflare Workers, WAF & Bot Defense

Zero-dependency Python 3.11+ companion laboratory for **Book 316** (`LS-202 $24` Pro Kit), part of `laabe-studio-devsecops-book-labs` (`v2.24.0`).

## Modules

1. `edge_security_waf_bot_auditor.py` — 18-rule static Edge Security, Cloudflare Workers, WAF & Bot Defense auditor (`EWF001`–`EWF018`) with OASIS SARIF 2.1.0 output and readiness scoring.
2. `edge_waf_rules_and_bot_defense_engine.py` — `EdgeUrlNormalizerAndCacheGuard` (path normalization, Web Cache Deception & unkeyed-header cache poisoning defense), `EdgeWafRuleEngine` (OWASP CRS anomaly scoring + CL/TE request smuggling), `BotFingerprintAndScoringEngine` (JA4 + behavioral scoring), and `EdgeRateLimiterEngine` (composite IP/JA4/route/API-key rate limiter).
3. `origin_shield_turnstile_and_edge_ledger.py` — `OriginShieldMtlsAndHmacVerifier` (mTLS + replay-protected HMAC-SHA256), `EdgeSsrfAndApiSchemaGuard` (IMDS/RFC 1918 block + JSON depth & GraphQL alias/depth guard), `EdgeLogPiiScrubber`, and HMAC-SHA256 `EdgeSecurityAuditLedger`.
4. `test_edge_security_waf_bot_lab_suite.py` — 341 offline unit tests (0 third-party deps, 0 network calls, 0 `.pyc`).

## Quick Start

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B edge_security_waf_bot_auditor.py --demo
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade (`LS-202 $24`)

Full production Cloudflare Workers TypeScript edge middleware, Terraform WAF/Bot/Rate-Limit modules, Origin Pull mTLS runbooks, and commercial licensing: **https://laabe-studio.pages.dev/**
