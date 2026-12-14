# Book 320 Companion Lab (320th Milestone Edition / Lab #113) -- 2027 GraphQL API Security, Depth Limits & Field-Level AuthZ

Zero-dependency Python 3.11+ MIT-licensed security engineering lab accompanying **Book 320** (*2027 320th Edition: GraphQL API Security, Depth Limits & Field-Level AuthZ*) and commercial kit **`LS-205 ($24)`**.

## Modules Included

1. **`graphql_security_depth_authz_auditor.py`** -- 18 deterministic audit rules (`GQL001`-`GQL018`) covering production introspection ban, query depth limits (`<=8`), complexity budgets (`<=1000`), alias caps (`<=15`), batching caps (`<=5`), SHA-256 persisted query allowlists, default-deny field-level AuthZ directives, BOLA/IDOR tenant ownership checks, field-suggestion suppression, stack-trace masking, directive/token/circular-fragment limits, CSRF guards, pagination caps (`<=100`), WebSocket subscription hardening, upload/SSRF bounds, zero hardcoded secrets, DataLoader/timeout gates, and fail-closed HMAC governance, with native **OASIS SARIF 2.1.0** export.
2. **`graphql_query_ast_complexity_engine.py`** -- Zero-dependency GraphQL Lexer + Recursive-Descent Parser + `GraphQLQuerySecurityAnalyzer` (depth, pagination-weighted complexity, alias/directive/token caps, circular fragment cycle detection, introspection blocking, and SHA-256 persisted query allowlisting).
3. **`graphql_field_authz_and_audit_ledger.py`** -- Default-deny `FieldLevelAuthzEngine` (RBAC/Scopes/MFA/Tenant & Object BOLA), `GraphQLRateAndBatchGuard` (cost-based token bucket, CSRF & batch checks, WebSocket subscription cap), and tamper-evident HMAC-SHA256 `GraphQLSecurityAuditLedger`.
4. **`test_graphql_security_depth_authz_lab_suite.py`** -- **365 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-205 ($24)`** (*GraphQL API Security, Depth Limits & Field-Level AuthZ Pro Kit*) at https://laabe-studio.pages.dev/ for turnkey Apollo/Yoga/Hasura/Strawberry middleware policy packs, CI/CD SARIF security gates, OWASP API Top 10 crosswalk packs, and multi-seat commercial licensing.
