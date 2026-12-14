# Book 324 Companion Lab (Lab #115) -- 2027 Production JWT, JWKS Key Rotation & Zero-Trust Token Defense

Zero-dependency Python 3.11+ MIT-licensed security engineering lab accompanying **Book 324** (*2027 Production JWT, JWKS Key Rotation & Zero-Trust Token Defense*) and commercial kit **`LS-208 ($24)`**.

## Modules Included

1. **`jwt_jwks_zerotrust_auditor.py`** -- 18 deterministic audit rules (`JWT001`-`JWT018`) covering `alg=none` bans, asymmetric algorithm pinning (`EdDSA`/`ES256`/`RS256`/`PS256`) against `RS256`->`HS256` confusion, untrusted `jwk`/`jku`/`x5u`/`x5c` header injection bans, strict `kid` sanitization, exact `iss`/`aud` validation, bounded access token TTL (`<= 900s`) and temporal claims (`exp`/`iat`/`nbf`), tight clock skew (`<= 30s`), `jti` anti-replay/revocation, OAuth 2.1 refresh token rotation with reuse family revocation, zero-downtime dual-key JWKS rotation, HTTPS-pinned JWKS fetching & negative-cache DoS rate limiting, RFC 9068 `typ=at+jwt` validation, DPoP/mTLS sender-constrained tokens, zero PII in JWS payloads, cookie/transport hardening, KMS/HSM signing key hygiene, RFC 7515 `crit` header enforcement, and fail-closed HMAC audit ledgers, with native **OASIS SARIF 2.1.0** output.
2. **`jwt_crypto_and_jwks_rotation_engine.py`** -- Pure-stdlib Base64URL codec, RFC 7638 JWK thumbprint calculator, `JwksKeyRingManager` (zero-downtime rotation, grace-window retirement, emergency revocation, unknown-`kid` rate-limiting), and `ZeroTrustJwtVerifier` (full RFC 7515/7519/8725/9068 enforcement).
3. **`refresh_rotation_and_token_audit_ledger.py`** -- `RefreshTokenFamilyStore` (generation tracking & automatic entire-family revocation on replay), `DpopProofValidator` (RFC 9449 `htm`/`htu`/`iat`/`ath`/`jti`/`jkt` validation), and tamper-evident HMAC-SHA256 `TokenSecurityAuditLedger` (zero raw-JWT logging).
4. **`test_jwt_jwks_zerotrust_lab_suite.py`** -- **395 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-208 ($24)`** (*JWT/JWKS KeyRotation, AlgorithmConfusion & ClockSkew Auth Shield Pro Kit*) at https://laabe-studio.pages.dev/ for 24-rule production CLI packs, TypeScript/Python auth middleware starters, interactive SARIF workbench, and multi-seat commercial licensing.
