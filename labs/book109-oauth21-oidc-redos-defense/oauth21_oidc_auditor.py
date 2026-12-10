#!/usr/bin/env python3
"""
oauth21_oidc_auditor.py — Zero-Dependency OAuth 2.1 & OpenID Connect 1.0 Security Auditor.
Companion reference engine for Book109 and LS-49 OAuthGate Pro.
Pure Python 3.11+ standard library only (zero third-party dependencies).
Implements 22 deterministic security rules (OAUTH-001 through OAUTH-022) + SARIF 2.1.0 output.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

SEVERITY_PENALTY = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 0}
ALLOWED_ASYMMETRIC_ALGS = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}
PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class OAuthFinding:
    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str
    location: str = "oauth_config"


@dataclass
class OAuthAuditReport:
    target: str
    score: int
    passed: bool
    exit_code: int
    findings: List[OAuthFinding] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "score": self.score,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "metrics": self.metrics,
            "findings": [asdict(f) for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Cryptographic Helpers (Pure Stdlib)
# ---------------------------------------------------------------------------

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise ValueError("Empty base64url segment")
    if "+" in segment or "/" in segment or "=" in segment:
        raise ValueError("Non-canonical base64url encoding detected")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def compute_pkce_s256(code_verifier: str) -> str:
    """RFC 7636 / OAuth 2.1 S256 code_challenge = BASE64URL(SHA256(ASCII(code_verifier)))."""
    if not PKCE_VERIFIER_RE.match(code_verifier):
        raise ValueError("code_verifier violates RFC 7636 charset or 43..128 length bounds")
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return b64url_encode(digest)


def verify_pkce_s256(code_verifier: str, expected_challenge: str) -> bool:
    try:
        derived = compute_pkce_s256(code_verifier)
    except ValueError:
        return False
    return hmac.compare_digest(derived, expected_challenge)


def compute_oidc_half_hash(value: str, alg: str = "RS256") -> str:
    """OIDC Core 1.0 Section 3.1.3.6 / 3.3.2.11 left-most half of hash digest."""
    bits = alg[-3:] if len(alg) >= 3 else "256"
    hash_fn = {"256": hashlib.sha256, "384": hashlib.sha384, "512": hashlib.sha512}.get(bits, hashlib.sha256)
    digest = hash_fn(value.encode("ascii")).digest()
    return b64url_encode(digest[: len(digest) // 2])


def build_synthetic_jwt(header: Dict[str, Any], payload: Dict[str, Any], secret: bytes = b"test-signing-key") -> str:
    """Deterministic offline JWT builder for unit tests and air-gapped verification harnesses."""
    h_b64 = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p_b64 = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{b64url_encode(sig)}"


# ---------------------------------------------------------------------------
# Redirect URI Security Validator
# ---------------------------------------------------------------------------

def is_loopback_host(host: Optional[str]) -> bool:
    if not host:
        return False
    low = host.lower().strip("[]")
    if low in LOOPBACK_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(low)
        return ip.is_loopback
    except ValueError:
        return False


def audit_redirect_uri(uri: str, location: str = "redirect_uris") -> List[OAuthFinding]:
    findings: List[OAuthFinding] = []
    if not uri or not isinstance(uri, str):
        findings.append(OAuthFinding(
            "OAUTH-005", "HIGH", "Empty or non-string redirect_uri",
            "A registered redirect_uri is blank or malformed.",
            "Register explicit, exact-match HTTPS redirect URIs.", location,
        ))
        return findings

    if "*" in uri:
        findings.append(OAuthFinding(
            "OAUTH-005", "CRITICAL", "Wildcard detected in redirect_uri",
            f"Redirect URI '{uri}' uses wildcard matching, enabling authorization code exfiltration.",
            "Remove all wildcards; enforce exact string comparison per OAuth 2.1 Section 2.3.1.", location,
        ))

    parsed = urllib.parse.urlsplit(uri)
    scheme = parsed.scheme.lower()
    if scheme in {"javascript", "data", "vbscript", "file"}:
        findings.append(OAuthFinding(
            "OAUTH-006", "CRITICAL", "Dangerous executable URI scheme in redirect_uri",
            f"Redirect URI '{uri}' uses forbidden scheme '{scheme}'.",
            "Permit only https:// (or http:// strictly for native loopback).", location,
        ))
    elif scheme == "http" and not is_loopback_host(parsed.hostname):
        findings.append(OAuthFinding(
            "OAUTH-006", "HIGH", "Plaintext HTTP redirect_uri on non-loopback host",
            f"Redirect URI '{uri}' exposes authorization codes over unencrypted HTTP.",
            "Mandate HTTPS for all non-loopback redirect URIs (OAuth 2.1 Section 2.3.1).", location,
        ))
    elif scheme not in {"https", "http"} and not re.match(r"^[a-z][a-z0-9+\-.]*\.[a-z0-9+\-.]+$", scheme):
        findings.append(OAuthFinding(
            "OAUTH-006", "MEDIUM", "Unqualified custom URI scheme in redirect_uri",
            f"Redirect URI '{uri}' uses a non-reverse-DNS custom scheme vulnerable to app hijacking.",
            "Use HTTPS Universal Links / App Links or reverse-DNS schemes (RFC 8252).", location,
        ))

    if parsed.fragment:
        findings.append(OAuthFinding(
            "OAUTH-007", "HIGH", "Fragment component present in redirect_uri",
            f"Redirect URI '{uri}' contains a '#fragment' component prohibited by OAuth 2.1.",
            "Strip fragment components from all registered redirect URIs.", location,
        ))

    if "@" in parsed.netloc:
        findings.append(OAuthFinding(
            "OAUTH-008", "CRITICAL", "Userinfo '@' authority confusion in redirect_uri",
            f"Redirect URI '{uri}' embeds userinfo '@' in authority, risking parser-differential open redirects.",
            "Reject all redirect URIs containing '@' in the authority section.", location,
        ))

    decoded_path = urllib.parse.unquote(parsed.path or "")
    if ".." in decoded_path.split("/") or "\\" in decoded_path or "//" in decoded_path:
        findings.append(OAuthFinding(
            "OAUTH-008", "HIGH", "Path traversal or normalization ambiguity in redirect_uri",
            f"Redirect URI '{uri}' contains dot-segments, backslashes, or double slashes.",
            "Canonicalize and forbid relative dot-segments and backslashes in redirect URIs.", location,
        ))

    return findings


# ---------------------------------------------------------------------------
# 22-Rule OAuth 2.1 & OIDC Security Auditor (OAUTH-001 .. OAUTH-022)
# ---------------------------------------------------------------------------

class OAuth21OIDCAuditor:
    """Deterministic static + runtime auditor for OAuth 2.1 clients, AS metadata, and OIDC ID Tokens."""

    def audit_bundle(self, bundle: Dict[str, Any], now: Optional[int] = None) -> OAuthAuditReport:
        findings: List[OAuthFinding] = []
        now_ts = int(now if now is not None else time.time())
        target = str(bundle.get("client_id") or bundle.get("issuer") or "oauth21_bundle")

        self._audit_grant_and_response_types(bundle, findings)
        self._audit_pkce(bundle, findings)
        self._audit_redirect_uris(bundle, findings)
        self._audit_transport_and_tokens(bundle, findings)
        if "id_token" in bundle:
            self._audit_oidc_id_token(bundle, now_ts, findings)
        if "jwks" in bundle:
            self._audit_jwks(bundle["jwks"], findings)

        penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
        score = max(0, 100 - penalty)
        has_high_or_crit = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
        has_med = any(f.severity == "MEDIUM" for f in findings)
        exit_code = 2 if has_high_or_crit else (1 if has_med else 0)
        passed = exit_code == 0

        return OAuthAuditReport(
            target=target,
            score=score,
            passed=passed,
            exit_code=exit_code,
            findings=findings,
            metrics={
                "rules_evaluated": 22,
                "finding_count": len(findings),
                "critical": sum(1 for f in findings if f.severity == "CRITICAL"),
                "high": sum(1 for f in findings if f.severity == "HIGH"),
                "medium": sum(1 for f in findings if f.severity == "MEDIUM"),
            },
        )

    def _audit_grant_and_response_types(self, b: Dict[str, Any], findings: List[OAuthFinding]) -> None:
        response_types = {str(x).lower() for x in b.get("response_types", [])}
        grant_types = {str(x).lower() for x in b.get("grant_types", [])}

        # OAUTH-001: Implicit Grant Removal
        if any("token" in rt.split() for rt in response_types) or "implicit" in grant_types:
            findings.append(OAuthFinding(
                "OAUTH-001", "CRITICAL", "Deprecated OAuth 2.0 Implicit Grant enabled",
                "response_types contains 'token' (Implicit Flow), removed in OAuth 2.1 due to token leakage in browser history and Referer headers.",
                "Migrate to Authorization Code Flow with PKCE (response_type=code, code_challenge_method=S256).",
                "response_types",
            ))

        # OAUTH-002: Resource Owner Password Credentials (ROPC) Removal
        if "password" in grant_types:
            findings.append(OAuthFinding(
                "OAUTH-002", "CRITICAL", "Deprecated Resource Owner Password Credentials (ROPC) grant enabled",
                "grant_types includes 'password', removed in OAuth 2.1 because it bypasses MFA/passkeys and exposes raw credentials to clients.",
                "Eliminate grant_type=password; use Authorization Code + PKCE or Device Authorization Grant.",
                "grant_types",
            ))

    def _audit_pkce(self, b: Dict[str, Any], findings: List[OAuthFinding]) -> None:
        pkce_required = b.get("pkce_required", False)
        methods = [str(m) for m in b.get("code_challenge_methods_supported", [])]
        method = str(b.get("code_challenge_method", ""))

        # OAUTH-003: Mandatory PKCE for all Authorization Code clients in OAuth 2.1
        if not pkce_required:
            findings.append(OAuthFinding(
                "OAUTH-003", "CRITICAL", "PKCE not enforced for Authorization Code flow",
                "OAuth 2.1 Section 4.1 mandates PKCE for both public and confidential clients to stop code interception and injection.",
                "Set pkce_required=true and reject authorization requests omitting code_challenge.",
                "pkce",
            ))

        # OAUTH-004: S256 Mandatory, reject 'plain'
        if "plain" in [m.lower() for m in methods] or method.lower() == "plain":
            findings.append(OAuthFinding(
                "OAUTH-004", "HIGH", "Weak PKCE method 'plain' permitted",
                "Allowing code_challenge_method=plain negates cryptographic protection when authorization requests are logged or observed.",
                "Restrict code_challenge_methods_supported strictly to ['S256'].",
                "pkce",
            ))
        elif methods and "S256" not in methods:
            findings.append(OAuthFinding(
                "OAUTH-004", "HIGH", "PKCE S256 not listed as supported",
                f"Configured PKCE methods {methods} do not include mandatory 'S256'.",
                "Configure code_challenge_methods_supported=['S256'].",
                "pkce",
            ))

        # Runtime PKCE cryptographic verification if verifier + challenge supplied
        if "code_verifier" in b and "code_challenge" in b:
            if not verify_pkce_s256(str(b["code_verifier"]), str(b["code_challenge"])):
                findings.append(OAuthFinding(
                    "OAUTH-004", "CRITICAL", "PKCE S256 cryptographic verification failed",
                    "BASE64URL(SHA256(code_verifier)) does not match code_challenge or verifier violates 43..128 RFC 7636 bounds.",
                    "Generate >= 256 bits of CSPRNG entropy for code_verifier and verify S256 digest in constant time.",
                    "pkce_runtime",
                ))

    def _audit_redirect_uris(self, b: Dict[str, Any], findings: List[OAuthFinding]) -> None:
        uris = b.get("redirect_uris", [])
        if not uris:
            findings.append(OAuthFinding(
                "OAUTH-005", "HIGH", "No redirect_uris registered",
                "Authorization Code client configuration lacks explicit redirect_uris.",
                "Register exact HTTPS redirect_uris and reject unregistered callback URLs.",
                "redirect_uris",
            ))
            return
        for idx, u in enumerate(uris):
            findings.extend(audit_redirect_uri(u, f"redirect_uris[{idx}]"))

        if b.get("allow_partial_redirect_match", False):
            findings.append(OAuthFinding(
                "OAUTH-005", "CRITICAL", "Partial/prefix redirect_uri matching enabled",
                "Prefix matching allows attackers to redirect codes to open redirectors under the same host.",
                "Disable prefix matching; require exact byte-for-byte redirect_uri equality.",
                "redirect_uris",
            ))

    def _audit_transport_and_tokens(self, b: Dict[str, Any], findings: List[OAuthFinding]) -> None:
        # OAUTH-009: Access token in query string prohibited in OAuth 2.1
        if b.get("allow_token_in_query", False):
            findings.append(OAuthFinding(
                "OAUTH-009", "HIGH", "Bearer access tokens permitted in URI query parameters",
                "OAuth 2.1 Section 5.2.1.1 forbids passing bearer tokens in query strings (leaks into access logs and Referer).",
                "Accept bearer tokens exclusively via the HTTP Authorization header.",
                "transport",
            ))

        # OAUTH-010: Refresh token rotation / sender constraining for public clients
        client_type = str(b.get("client_type", "confidential")).lower()
        rt_rot = bool(b.get("refresh_token_rotation", False))
        sender_constrained = bool(b.get("dpop_required", False) or b.get("mtls_bound_tokens", False))
        if client_type == "public" and not (rt_rot or sender_constrained):
            findings.append(OAuthFinding(
                "OAUTH-010", "HIGH", "Public client refresh tokens neither rotated nor sender-constrained",
                "OAuth 2.1 Section 4.3.1 mandates refresh tokens for public clients be sender-constrained (DPoP/mTLS) or rotated with reuse detection.",
                "Enable refresh_token_rotation with reuse revocation or bind tokens with DPoP (RFC 9449).",
                "refresh_tokens",
            ))

        # OAUTH-011: State parameter / Mix-Up protection (RFC 9207 iss parameter)
        if not b.get("enforce_state_csrf", True):
            findings.append(OAuthFinding(
                "OAUTH-011", "HIGH", "CSRF state parameter validation disabled",
                "Disabling state binding exposes clients to login CSRF and cross-session authorization injection.",
                "Generate per-transaction unpredictable state tied to the user agent session.",
                "csrf",
            ))

        if b.get("multi_issuer_client", False) and not b.get("authorization_response_iss_parameter_supported", False):
            findings.append(OAuthFinding(
                "OAUTH-012", "MEDIUM", "Missing RFC 9207 'iss' response validation for multi-AS client",
                "Clients interacting with multiple Authorization Servers without RFC 9207 'iss' validation are vulnerable to Mix-Up attacks.",
                "Validate the 'iss' authorization response parameter or use distinct per-issuer redirect URIs.",
                "mix_up",
            ))

        # OAUTH-013: Access token lifetime hygiene
        ttl = int(b.get("access_token_ttl_seconds", 900))
        if ttl > 3600:
            findings.append(OAuthFinding(
                "OAUTH-013", "MEDIUM", "Excessive access token TTL",
                f"access_token_ttl_seconds={ttl}s exceeds the 3600s production ceiling.",
                "Keep access token lifetimes between 300s and 900s and rely on rotated refresh tokens.",
                "tokens",
            ))

    def _audit_oidc_id_token(self, b: Dict[str, Any], now_ts: int, findings: List[OAuthFinding]) -> None:
        token = str(b.get("id_token", ""))
        parts = token.split(".")
        if len(parts) != 3:
            findings.append(OAuthFinding(
                "OAUTH-014", "CRITICAL", "Malformed OIDC ID Token structure",
                f"Expected 3 compact JWS segments, received {len(parts)}.",
                "Reject non-compact or truncated JWTs before claim extraction.",
                "id_token",
            ))
            return

        try:
            header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
            payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
            sig_bytes = b64url_decode(parts[2])
        except Exception as exc:
            findings.append(OAuthFinding(
                "OAUTH-014", "CRITICAL", "Invalid Base64URL or JSON in OIDC ID Token",
                f"Failed to decode JWT header/payload/signature: {exc}",
                "Enforce strict RFC 7515 base64url decoding without padding or non-URL characters.",
                "id_token",
            ))
            return

        # OAUTH-015: Algorithm governance (block alg=none, block HS* confusion when asymmetric expected)
        alg = str(header.get("alg", ""))
        if not alg or alg.lower() == "none":
            findings.append(OAuthFinding(
                "OAUTH-015", "CRITICAL", "Unsigned JWT ('alg: none') accepted or present",
                "ID Token declares alg='none' or omits alg, allowing trivial authentication forgery.",
                "Explicitly pin allowed asymmetric JWS algorithms (e.g., RS256, ES256, EdDSA).",
                "id_token.header.alg",
            ))
        elif alg.startswith("HS") and b.get("require_asymmetric_id_token", True):
            findings.append(OAuthFinding(
                "OAUTH-015", "CRITICAL", "Symmetric HMAC algorithm used for OIDC ID Token",
                f"ID Token uses '{alg}' while asymmetric verification is required (key-confusion attack risk).",
                "Require asymmetric signing algorithms (ES256/RS256/EdDSA) verified via issuer JWKS.",
                "id_token.header.alg",
            ))
        elif alg not in ALLOWED_ASYMMETRIC_ALGS and not alg.startswith("HS"):
            findings.append(OAuthFinding(
                "OAUTH-015", "HIGH", "Unapproved JWS algorithm in ID Token",
                f"Algorithm '{alg}' is outside the approved enterprise algorithm set.",
                "Allow only RS256/ES256/PS256/EdDSA (or 384/512 equivalents).",
                "id_token.header.alg",
            ))

        if not sig_bytes:
            findings.append(OAuthFinding(
                "OAUTH-015", "CRITICAL", "Empty JWS signature segment",
                "ID Token has an empty cryptographic signature segment.",
                "Reject all tokens with empty signatures.",
                "id_token.signature",
            ))

        # OAUTH-016: Dangerous header injection (jku/x5u/jwk inline trust)
        for bad_hdr in ("jku", "x5u", "jwk", "x5c"):
            if bad_hdr in header:
                findings.append(OAuthFinding(
                    "OAUTH-016", "CRITICAL", f"Embedded key header '{bad_hdr}' in JWT header",
                    f"Header contains '{bad_hdr}', which can redirect key resolution to attacker-controlled infrastructure (SSRF/key injection).",
                    "Ignore embedded key headers; resolve keys solely from pinned issuer jwks_uri.",
                    f"id_token.header.{bad_hdr}",
                ))

        # OAUTH-017: Issuer exact match + HTTPS enforcement
        expected_iss = b.get("expected_issuer")
        tok_iss = payload.get("iss")
        if not isinstance(tok_iss, str) or not tok_iss.startswith("https://"):
            findings.append(OAuthFinding(
                "OAUTH-017", "HIGH", "ID Token issuer is missing or non-HTTPS",
                f"Claim iss='{tok_iss}' violates OIDC Core 1.0 Section 2 HTTPS requirement.",
                "Require exact HTTPS issuer URL matching OIDC Discovery metadata.",
                "id_token.payload.iss",
            ))
        elif expected_iss and tok_iss != expected_iss:
            findings.append(OAuthFinding(
                "OAUTH-017", "CRITICAL", "ID Token issuer mismatch",
                f"Claim iss='{tok_iss}' does not exactly equal expected_issuer='{expected_iss}'.",
                "Enforce exact string comparison on 'iss' without trailing-slash normalization.",
                "id_token.payload.iss",
            ))

        # OAUTH-018: Audience (aud) & Authorized Party (azp) verification
        expected_aud = b.get("expected_audience") or b.get("client_id")
        tok_aud = payload.get("aud")
        aud_list = [tok_aud] if isinstance(tok_aud, str) else (tok_aud if isinstance(tok_aud, list) else [])
        if expected_aud and expected_aud not in aud_list:
            findings.append(OAuthFinding(
                "OAUTH-018", "CRITICAL", "ID Token audience does not include client_id",
                f"Claim aud={tok_aud!r} does not contain expected client_id='{expected_aud}' (confused deputy risk).",
                "Reject ID Tokens whose 'aud' does not include the relying party's client_id.",
                "id_token.payload.aud",
            ))
        if len(aud_list) > 1:
            azp = payload.get("azp")
            if not azp or (expected_aud and azp != expected_aud):
                findings.append(OAuthFinding(
                    "OAUTH-018", "HIGH", "Multi-audience ID Token missing or mismatched 'azp'",
                    f"OIDC Core 1.0 Section 3.1.3.7 requires 'azp' to match client_id when 'aud' contains multiple values (azp={azp!r}).",
                    "Verify payload['azp'] == client_id for all multi-audience ID Tokens.",
                    "id_token.payload.azp",
                ))

        # OAUTH-019: Expiration (exp), Not-Before (nbf), Issued-At (iat) & clock skew
        skew = int(b.get("clock_skew_seconds", 60))
        exp = payload.get("exp")
        iat = payload.get("iat")
        nbf = payload.get("nbf")
        if not isinstance(exp, (int, float)) or not isinstance(iat, (int, float)):
            findings.append(OAuthFinding(
                "OAUTH-019", "CRITICAL", "Missing mandatory 'exp' or 'iat' claim in ID Token",
                "OIDC Core 1.0 mandates numeric 'exp' and 'iat' claims.",
                "Reject ID Tokens lacking numeric 'exp' or 'iat' timestamps.",
                "id_token.payload.exp",
            ))
        else:
            if exp + skew <= now_ts:
                findings.append(OAuthFinding(
                    "OAUTH-019", "CRITICAL", "Expired OIDC ID Token",
                    f"Token exp={exp} is in the past relative to now={now_ts} (skew={skew}s).",
                    "Reject expired ID Tokens immediately.",
                    "id_token.payload.exp",
                ))
            if iat - skew > now_ts:
                findings.append(OAuthFinding(
                    "OAUTH-019", "HIGH", "ID Token 'iat' timestamp lies in the future",
                    f"Token iat={iat} exceeds current time {now_ts} + skew {skew}s.",
                    "Check clock synchronization (NTP) and reject future-dated tokens.",
                    "id_token.payload.iat",
                ))
        if isinstance(nbf, (int, float)) and nbf - skew > now_ts:
            findings.append(OAuthFinding(
                "OAUTH-019", "HIGH", "ID Token not yet valid ('nbf' in future)",
                f"Token nbf={nbf} exceeds current time {now_ts} + skew {skew}s.",
                "Reject tokens prior to their nbf validity window.",
                "id_token.payload.nbf",
            ))

        # OAUTH-020: Nonce replay protection
        expected_nonce = b.get("expected_nonce")
        tok_nonce = payload.get("nonce")
        if expected_nonce:
            if not isinstance(tok_nonce, str) or not hmac.compare_digest(tok_nonce, str(expected_nonce)):
                findings.append(OAuthFinding(
                    "OAUTH-020", "CRITICAL", "OIDC nonce mismatch or missing",
                    "ID Token 'nonce' does not match the session-bound authentication request nonce.",
                    "Bind a fresh CSPRNG nonce to the user session and validate in constant time.",
                    "id_token.payload.nonce",
                ))

        # OAUTH-021: Detached token hash binding (at_hash / c_hash)
        if "access_token" in b and "at_hash" in payload:
            calc_at = compute_oidc_half_hash(str(b["access_token"]), alg or "RS256")
            if not hmac.compare_digest(calc_at, str(payload["at_hash"])):
                findings.append(OAuthFinding(
                    "OAUTH-021", "CRITICAL", "OIDC at_hash verification failed (access token substitution)",
                    f"Computed at_hash '{calc_at}' does not match ID Token claim '{payload['at_hash']}'.",
                    "Reject swapped access tokens when at_hash does not match.",
                    "id_token.payload.at_hash",
                ))
        if "authorization_code" in b and "c_hash" in payload:
            calc_c = compute_oidc_half_hash(str(b["authorization_code"]), alg or "RS256")
            if not hmac.compare_digest(calc_c, str(payload["c_hash"])):
                findings.append(OAuthFinding(
                    "OAUTH-021", "CRITICAL", "OIDC c_hash verification failed (code substitution)",
                    f"Computed c_hash '{calc_c}' does not match ID Token claim '{payload['c_hash']}'.",
                    "Reject hybrid-flow responses with invalid c_hash.",
                    "id_token.payload.c_hash",
                ))

    def _audit_jwks(self, jwks: Dict[str, Any], findings: List[OAuthFinding]) -> None:
        # OAUTH-022: JWKS key hygiene (private material leakage, weak RSA, duplicate kid)
        keys = jwks.get("keys", [])
        seen_kids = set()
        for idx, k in enumerate(keys):
            loc = f"jwks.keys[{idx}]"
            kid = k.get("kid")
            if not kid:
                findings.append(OAuthFinding(
                    "OAUTH-022", "MEDIUM", "JWKS entry missing 'kid' identifier",
                    "Keys without 'kid' complicate safe key rotation and cache invalidation.",
                    "Assign unique stable 'kid' thumbprints to every published JWK.", loc,
                ))
            elif kid in seen_kids:
                findings.append(OAuthFinding(
                    "OAUTH-022", "HIGH", f"Duplicate 'kid' ({kid}) in JWKS",
                    "Ambiguous kid collisions break deterministic signature verification.",
                    "Ensure every key in jwks_uri has a unique kid.", loc,
                ))
            else:
                seen_kids.add(kid)

            # Check accidental private key publication
            if any(priv in k for priv in ("d", "p", "q", "dp", "dq", "qi", "k")):
                findings.append(OAuthFinding(
                    "OAUTH-022", "CRITICAL", "Private or symmetric key material exposed in public JWKS",
                    f"JWK kid='{kid}' exposes private/secret parameters ({[x for x in ('d','p','q','k') if x in k]}).",
                    "Strip all private key components immediately and rotate compromised signing keys.", loc,
                ))

            # Check RSA modulus size if kty == RSA
            if k.get("kty") == "RSA" and isinstance(k.get("n"), str):
                try:
                    mod_bits = len(b64url_decode(k["n"])) * 8
                    if mod_bits < 2048:
                        findings.append(OAuthFinding(
                            "OAUTH-022", "CRITICAL", f"Weak RSA key modulus ({mod_bits} bits) in JWKS",
                            "RSA keys shorter than 2048 bits are insecure for OIDC signing.",
                            "Rotate to RSA >= 2048 bits (or ECDSA P-256 / Ed25519).", loc,
                        ))
                except ValueError:
                    findings.append(OAuthFinding(
                        "OAUTH-022", "HIGH", "Malformed RSA modulus in JWKS",
                        f"JWK kid='{kid}' has invalid base64url modulus 'n'.",
                        "Republish valid RFC 7517 JWK parameters.", loc,
                    ))


def export_oauth_sarif(report: OAuthAuditReport) -> Dict[str, Any]:
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "OAuth21OIDCAuditor",
                        "version": "1.0.0",
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": [
                            {"id": f.rule_id, "shortDescription": {"text": f.title}}
                            for f in {x.rule_id: x for x in report.findings}.values()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": level_map.get(f.severity, "warning"),
                        "message": {"text": f"{f.title}: {f.detail} Remediation: {f.remediation}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": report.target},
                                    "region": {"snippet": {"text": f.location}},
                                }
                            }
                        ],
                    }
                    for f in report.findings
                ],
            }
        ],
    }
