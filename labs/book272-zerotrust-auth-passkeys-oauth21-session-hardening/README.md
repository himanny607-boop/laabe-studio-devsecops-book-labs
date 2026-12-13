# Book272 Companion Code Lab — 2027 Zero-Trust Auth, Passkeys, OAuth 2.1 & Session Hardening

> **Book:** *2027 Zero-Trust Auth, Passkeys, OAuth 2.1 & Session Hardening* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `260` Independent Unit Tests (`100% PASS`)
> **Turnkey Pro Upgrade:** **`LS-170 ($29)`** — *Zero-Trust Auth, Passkeys, OAuth 2.1 & Session Hardening Pro Kit* -> https://laabe-studio.pages.dev/

## Modules Included

1. **`zerotrust_auth_config_auditor.py`** — 18-rule deterministic static security auditor (`ZTA001`–`ZTA018`) inspecting OAuth 2.1, OIDC, WebAuthn/Passkeys, JWT, and session policies for prohibited Implicit/ROPC grants, missing PKCE `S256`, wildcard `redirect_uri`, JWT `alg=none`/algorithm confusion, long access token TTLs, unrotated refresh tokens, missing DPoP/mTLS sender-constraint, weak cookies, wildcard CORS+credentials, weak WebAuthn `userVerification`, missing `signCount` clone monitoring, weak password hashes, missing step-up Passkeys, incomplete JWT claims, session fixation, missing back-channel revocation, missing rate limits, and token URL leakage. Exports JSON security scorecards and OASIS **SARIF 2.1.0**.
2. **`oauth21_pkce_passkey_engine.py`** — Pure Python stdlib protocol verifier implementing OAuth 2.1 PKCE (`S256` only) + single-use auth-code replay revocation, WebAuthn/Passkey ceremony verification (`rpIdHash`, `UP`/`UV`/`BE`/`BS` flags, 32-byte single-use challenges, `signCount` clone detection), strict JWT verification, and RFC 9449 DPoP proof (`htm`/`htu`/`ath` + `jti` replay cache).
3. **`session_hardening_and_rotation_engine.py`** — Zero-Trust session & refresh-token defense engine implementing refresh-token family rotation with O(1) reuse-detection family revocation, anti-fixation session ID rotation, dual idle/absolute timeouts, `__Host-` cookie builder/validator, and adaptive step-up Passkey (AAL3) risk evaluation.
4. **`test_zerotrust_auth_lab_suite.py`** — 260 zero-dependency `unittest` verification cases covering every audit rule, cryptographic protocol invariant, replay defense, and Zero-Trust policy edge case.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
