#!/usr/bin/env python3
"""
Book158 Pillar 2 Auditor: OAuth 2.1, OIDC Session Security & Sender-Constrained Token Auditor
Aligned with Companion Tooling: LS-83 / tool_158

Zero-dependency Python 3.11+ standard library only.
Implements 20 deterministic rules (OAUTH-001 through OAUTH-020) covering:
  - OAuth 2.1 grant deprecation (Implicit, ROPC) and mandatory PKCE S256
  - Strict redirect_uri matching, PAR (RFC 9126), state/nonce & iss parameter (RFC 9207)
  - Sender-constrained tokens via DPoP (RFC 9449) and mTLS (RFC 8705)
  - Refresh Token Rotation, Reuse Detection, and short-lived Access Token TTLs
  - Asymmetric JWT algorithms (ES256/RS256/EdDSA/PS256), claim validation, hardened cookies,
    OIDC Discovery HTTPS/JWKS rotation, private_key_jwt client auth, and Back-Channel Logout

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B oauth21_session_auditor.py <path> [--json]
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from typing import Any


PILLAR_NAME = "OAuth21Session"
TOOL_ID = "LS-83/tool_158"

SAFE_JWT_ALGS = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}
INSECURE_JWT_ALGS = {"NONE", "HS256", "HS384", "HS512"}

OAUTH_RULE_CATALOG: dict[str, dict[str, str]] = {
    "OAUTH-001": {
        "title": "Deprecated OAuth 2.0 Implicit Grant Enabled",
        "severity": "CRITICAL",
        "category": "OAuth 2.1 Grant Hygiene",
        "remediation": "Disable 'implicit' grant_types and 'token'/'id_token token' response_types; migrate to Authorization Code + PKCE S256.",
    },
    "OAUTH-002": {
        "title": "Deprecated Resource Owner Password Credentials (ROPC) Grant Enabled",
        "severity": "CRITICAL",
        "category": "OAuth 2.1 Grant Hygiene",
        "remediation": "Remove 'password' grant_type from authorization server and client registrations.",
    },
    "OAUTH-003": {
        "title": "PKCE S256 Not Strictly Enforced",
        "severity": "CRITICAL",
        "category": "Authorization Code Protection",
        "remediation": "Set require_pkce: true and restrict code_challenge_methods to ['S256'] only (disallow 'plain').",
    },
    "OAUTH-004": {
        "title": "Wildcard, Fragment, or Non-HTTPS Redirect URI Configured",
        "severity": "CRITICAL",
        "category": "Redirect URI Integrity",
        "remediation": "Register exact, HTTPS-only redirect_uris with no wildcard '*', no fragment '#', and no non-loopback http://.",
    },
    "OAUTH-005": {
        "title": "Missing Sender-Constrained Token Binding (DPoP or mTLS)",
        "severity": "HIGH",
        "category": "Token Binding",
        "remediation": "Enable DPoP (RFC 9449) or mTLS Certificate-Bound Access Tokens (RFC 8705) for API bearer protection.",
    },
    "OAUTH-006": {
        "title": "DPoP Proof Replay Protection Misconfigured",
        "severity": "HIGH",
        "category": "Token Binding",
        "remediation": "Enable dpop_nonce_required: true, jti replay cache, and keep dpop_max_clock_skew_seconds <= 60.",
    },
    "OAUTH-007": {
        "title": "Refresh Token Rotation Disabled",
        "severity": "HIGH",
        "category": "Session Lifecycle",
        "remediation": "Enable refresh_token_rotation: true so every refresh request mints a new single-use refresh token.",
    },
    "OAUTH-008": {
        "title": "Refresh Token Reuse Detection Disabled",
        "severity": "HIGH",
        "category": "Session Lifecycle",
        "remediation": "Enable refresh_token_reuse_detection: true to automatically revoke the entire token family upon replay.",
    },
    "OAUTH-009": {
        "title": "Excessive Access Token Lifetime (> 900 Seconds)",
        "severity": "MEDIUM",
        "category": "Token Lifetime",
        "remediation": "Reduce access_token_ttl_seconds to <= 900 seconds (15 minutes) for production APIs.",
    },
    "OAUTH-010": {
        "title": "Excessive Refresh Token Lifetime or Missing Idle Timeout",
        "severity": "MEDIUM",
        "category": "Token Lifetime",
        "remediation": "Cap refresh_token_ttl_seconds at <= 2592000 seconds (30 days) and configure refresh_token_idle_ttl_seconds.",
    },
    "OAUTH-011": {
        "title": "Insecure or Symmetric JWT Signing Algorithm Configured",
        "severity": "CRITICAL",
        "category": "Cryptographic Integrity",
        "remediation": "Use asymmetric algorithms (ES256, RS256, PS256, or EdDSA); prohibit 'none' and shared-secret HS* signing.",
    },
    "OAUTH-012": {
        "title": "Weak or Disabled JWT Claims Validation (iss/aud/exp)",
        "severity": "CRITICAL",
        "category": "Cryptographic Integrity",
        "remediation": "Enforce strict verification of iss, aud (non-wildcard), and exp claims on all resource servers.",
    },
    "OAUTH-013": {
        "title": "Session Cookie Missing HttpOnly Attribute",
        "severity": "HIGH",
        "category": "Session Cookie Hardening",
        "remediation": "Set session_cookie.http_only: true to block client-side script access to session identifiers.",
    },
    "OAUTH-014": {
        "title": "Session Cookie Missing Secure Flag or __Host- Prefix",
        "severity": "HIGH",
        "category": "Session Cookie Hardening",
        "remediation": "Set session_cookie.secure: true and prefix sensitive session cookies with '__Host-'.",
    },
    "OAUTH-015": {
        "title": "Session Cookie SameSite Set to None or Omitted",
        "severity": "MEDIUM",
        "category": "Session Cookie Hardening",
        "remediation": "Configure session_cookie.same_site to 'Strict' or 'Lax' to mitigate cross-site request forgery.",
    },
    "OAUTH-016": {
        "title": "OIDC Discovery / JWKS Over Plaintext HTTP or Excessive Cache TTL",
        "severity": "HIGH",
        "category": "OIDC Transport & Key Rotation",
        "remediation": "Serve issuer and jwks_uri strictly over HTTPS and cap jwks_cache_ttl_seconds <= 86400.",
    },
    "OAUTH-017": {
        "title": "Weak Client Authentication or Embedded Plaintext Client Secret",
        "severity": "HIGH",
        "category": "Client Authentication",
        "remediation": "Adopt private_key_jwt or tls_client_auth and remove static plaintext client_secret values from configuration files.",
    },
    "OAUTH-018": {
        "title": "Missing CSRF State, OIDC Nonce, or RFC 9207 Issuer Parameter",
        "severity": "HIGH",
        "category": "Protocol Defense",
        "remediation": "Require state, nonce, and authorization_response_iss_parameter_supported: true to defeat mix-up and CSRF flaws.",
    },
    "OAUTH-019": {
        "title": "Missing OIDC Back-Channel Logout or Token Revocation Endpoint",
        "severity": "MEDIUM",
        "category": "Session Termination",
        "remediation": "Configure backchannel_logout_uri (HTTPS), backchannel_logout_session_required: true, and revocation_endpoint.",
    },
    "OAUTH-020": {
        "title": "Wildcard OAuth Scopes or Missing Pushed Authorization Requests (PAR)",
        "severity": "HIGH",
        "category": "Least Privilege",
        "remediation": "Eliminate wildcard scopes ('*', 'admin:*') and enable require_pushed_authorization_requests (RFC 9126).",
    },
}


@dataclasses.dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    pillar: str
    severity: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    category: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _make_finding(rule_id: str, file_path: str, line: int, evidence: str) -> AuditFinding:
    meta = OAUTH_RULE_CATALOG[rule_id]
    return AuditFinding(
        rule_id=rule_id,
        pillar=PILLAR_NAME,
        severity=meta["severity"],
        title=meta["title"],
        file_path=file_path,
        line=max(1, line),
        evidence=evidence[:220],
        remediation=meta["remediation"],
        category=meta["category"],
    )


def _find_key_line(raw_text: str, key: str) -> int:
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if key in line:
            return idx
    return 1


def _is_oauth_document(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    markers = {
        "grant_types",
        "grant_types_supported",
        "response_types",
        "response_types_supported",
        "redirect_uris",
        "require_pkce",
        "code_challenge_methods_supported",
        "access_token_ttl_seconds",
        "session_cookie",
        "jwks_uri",
        "dpop",
        "mtls_token_binding",
        "token_endpoint_auth_method",
        "oauth2",
        "oidc",
    }
    return bool(markers.intersection(data.keys()))


def _unwrap_oauth_config(data: dict[str, Any]) -> dict[str, Any]:
    if isinstance(data.get("oauth2"), dict):
        merged = dict(data)
        merged.update(data["oauth2"])
        return merged
    if isinstance(data.get("oidc"), dict):
        merged = dict(data)
        merged.update(data["oidc"])
        return merged
    return data


def _audit_oauth_dict(cfg: dict[str, Any], raw_text: str, file_path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    cfg = _unwrap_oauth_config(cfg)

    grant_types = [str(g).lower() for g in (cfg.get("grant_types") or cfg.get("grant_types_supported") or [])]
    response_types = [str(r).lower() for r in (cfg.get("response_types") or cfg.get("response_types_supported") or [])]

    # OAUTH-001: Implicit grant
    if "implicit" in grant_types or any(rt in {"token", "id_token token", "token id_token"} for rt in response_types):
        ln = _find_key_line(raw_text, "grant_types") if "implicit" in grant_types else _find_key_line(raw_text, "response_types")
        findings.append(_make_finding("OAUTH-001", file_path, ln, f"Implicit flow enabled (grants={grant_types}, response_types={response_types})"))

    # OAUTH-002: ROPC grant
    if "password" in grant_types or "ropc" in grant_types:
        ln = _find_key_line(raw_text, "password")
        findings.append(_make_finding("OAUTH-002", file_path, ln, "ROPC 'password' grant_type enabled"))

    # OAUTH-003: PKCE S256 enforcement
    req_pkce = cfg.get("require_pkce")
    cc_methods = [str(m) for m in (cfg.get("code_challenge_methods_supported") or cfg.get("code_challenge_methods") or [])]
    if req_pkce is False or "plain" in [m.lower() for m in cc_methods] or (req_pkce is None and not cc_methods):
        ln = _find_key_line(raw_text, "pkce") if "pkce" in raw_text else _find_key_line(raw_text, "code_challenge")
        findings.append(_make_finding("OAUTH-003", file_path, ln, f"require_pkce={req_pkce}, methods={cc_methods}"))

    # OAUTH-004: redirect_uris validation
    redirects = cfg.get("redirect_uris") or []
    for uri in redirects:
        s_uri = str(uri).strip()
        is_loopback = bool(re.match(r"^http://(127\.0\.0\.1|\[::1\]|localhost)(:\d+)?/", s_uri))
        if "*" in s_uri or "#" in s_uri or (s_uri.startswith("http://") and not is_loopback) or not re.match(r"^https?://", s_uri):
            ln = _find_key_line(raw_text, s_uri)
            findings.append(_make_finding("OAUTH-004", file_path, ln, f"Unsafe redirect_uri: {s_uri}"))
            break

    # OAUTH-005 & OAUTH-006: Sender-constrained tokens (DPoP or mTLS)
    dpop_cfg = cfg.get("dpop") if isinstance(cfg.get("dpop"), dict) else {}
    dpop_enabled = bool(dpop_cfg.get("enabled", False) or cfg.get("dpop_signing_alg_values_supported"))
    mtls_enabled = bool(cfg.get("mtls_token_binding") or cfg.get("tls_client_certificate_bound_access_tokens"))
    if not dpop_enabled and not mtls_enabled:
        ln = _find_key_line(raw_text, "dpop") if "dpop" in raw_text else 1
        findings.append(_make_finding("OAUTH-005", file_path, ln, "Neither DPoP (RFC 9449) nor mTLS (RFC 8705) token binding enabled"))
    elif dpop_enabled and dpop_cfg:
        nonce_req = dpop_cfg.get("nonce_required", False)
        jti_cache = dpop_cfg.get("jti_replay_cache", False)
        skew = dpop_cfg.get("max_clock_skew_seconds", 0)
        if not nonce_req or not jti_cache or (isinstance(skew, (int, float)) and skew > 60):
            ln = _find_key_line(raw_text, "dpop")
            findings.append(_make_finding("OAUTH-006", file_path, ln, f"DPoP replay settings weak (nonce={nonce_req}, jti_cache={jti_cache}, skew={skew}s)"))

    # OAUTH-007: Refresh token rotation
    if cfg.get("refresh_token_rotation") is False:
        ln = _find_key_line(raw_text, "refresh_token_rotation")
        findings.append(_make_finding("OAUTH-007", file_path, ln, "refresh_token_rotation: false"))

    # OAUTH-008: Refresh token reuse detection
    if cfg.get("refresh_token_reuse_detection") is False:
        ln = _find_key_line(raw_text, "refresh_token_reuse_detection")
        findings.append(_make_finding("OAUTH-008", file_path, ln, "refresh_token_reuse_detection: false"))

    # OAUTH-009: Access token TTL <= 900s
    at_ttl = cfg.get("access_token_ttl_seconds")
    if isinstance(at_ttl, (int, float)) and at_ttl > 900:
        ln = _find_key_line(raw_text, "access_token_ttl_seconds")
        findings.append(_make_finding("OAUTH-009", file_path, ln, f"access_token_ttl_seconds={at_ttl} exceeds 900s ceiling"))

    # OAUTH-010: Refresh token TTL <= 2592000s and idle timeout present
    rt_ttl = cfg.get("refresh_token_ttl_seconds")
    rt_idle = cfg.get("refresh_token_idle_ttl_seconds")
    if (isinstance(rt_ttl, (int, float)) and rt_ttl > 2592000) or (rt_ttl is not None and not rt_idle):
        ln = _find_key_line(raw_text, "refresh_token_ttl_seconds")
        findings.append(_make_finding("OAUTH-010", file_path, ln, f"refresh_token_ttl_seconds={rt_ttl}, idle_ttl={rt_idle}"))

    # OAUTH-011: JWT signing algorithms
    algs = cfg.get("jwt_signing_algs") or cfg.get("id_token_signing_alg_values_supported") or []
    if isinstance(algs, str):
        algs = [algs]
    algs_upper = [str(a).upper() for a in algs]
    if any(a in INSECURE_JWT_ALGS for a in algs_upper):
        ln = _find_key_line(raw_text, "signing_alg")
        findings.append(_make_finding("OAUTH-011", file_path, ln, f"Insecure JWT signing algorithm in {algs}"))

    # OAUTH-012: JWT claims validation (iss/aud/exp)
    jwt_val = cfg.get("jwt_validation") if isinstance(cfg.get("jwt_validation"), dict) else {}
    if jwt_val:
        bad_flags = [k for k in ("verify_iss", "verify_aud", "verify_exp") if jwt_val.get(k) is False]
        aud_val = jwt_val.get("expected_audience", "")
        if bad_flags or aud_val == "*":
            ln = _find_key_line(raw_text, "jwt_validation")
            findings.append(_make_finding("OAUTH-012", file_path, ln, f"Disabled JWT checks={bad_flags}, expected_audience={aud_val!r}"))

    # OAUTH-013, OAUTH-014, OAUTH-015: Session cookie hardening
    cookie = cfg.get("session_cookie") if isinstance(cfg.get("session_cookie"), dict) else {}
    if cookie:
        if cookie.get("http_only") is False:
            ln = _find_key_line(raw_text, "http_only")
            findings.append(_make_finding("OAUTH-013", file_path, ln, "session_cookie.http_only is false"))
        c_name = str(cookie.get("name", ""))
        if cookie.get("secure") is False or (c_name and not c_name.startswith("__Host-")):
            ln = _find_key_line(raw_text, "session_cookie")
            findings.append(_make_finding("OAUTH-014", file_path, ln, f"Cookie secure={cookie.get('secure')}, name={c_name!r} lacks __Host- prefix"))
        same_site = str(cookie.get("same_site", "")).lower()
        if same_site not in {"strict", "lax"}:
            ln = _find_key_line(raw_text, "same_site")
            findings.append(_make_finding("OAUTH-015", file_path, ln, f"session_cookie.same_site={same_site!r} (expected Strict or Lax)"))

    # OAUTH-016: OIDC Discovery / JWKS HTTPS & cache TTL
    issuer = str(cfg.get("issuer", ""))
    jwks_uri = str(cfg.get("jwks_uri", ""))
    jwks_ttl = cfg.get("jwks_cache_ttl_seconds")
    if (issuer.startswith("http://")) or (jwks_uri.startswith("http://")) or (isinstance(jwks_ttl, (int, float)) and jwks_ttl > 86400):
        ln = _find_key_line(raw_text, "jwks_uri") if jwks_uri else _find_key_line(raw_text, "issuer")
        findings.append(_make_finding("OAUTH-016", file_path, ln, f"issuer={issuer!r}, jwks_uri={jwks_uri!r}, jwks_cache_ttl={jwks_ttl}"))

    # OAUTH-017: Weak client auth or static client_secret
    auth_method = str(cfg.get("token_endpoint_auth_method", "")).lower()
    client_secret = cfg.get("client_secret")
    if auth_method in {"client_secret_post", "client_secret_basic"} or (isinstance(client_secret, str) and len(client_secret.strip()) > 0 and not client_secret.startswith("${")):
        ln = _find_key_line(raw_text, "client_secret") if "client_secret" in raw_text else _find_key_line(raw_text, "token_endpoint_auth_method")
        findings.append(_make_finding("OAUTH-017", file_path, ln, f"Weak client auth method={auth_method!r} or embedded static client_secret"))

    # OAUTH-018: state, nonce, RFC 9207 iss parameter
    if cfg.get("require_state") is False or cfg.get("require_nonce") is False or cfg.get("authorization_response_iss_parameter_supported") is False:
        ln = _find_key_line(raw_text, "require_state") if "require_state" in raw_text else _find_key_line(raw_text, "authorization_response_iss_parameter_supported")
        findings.append(_make_finding("OAUTH-018", file_path, ln, "Missing state/nonce verification or RFC 9207 iss parameter support"))

    # OAUTH-019: Back-channel logout & token revocation
    bcl_uri = cfg.get("backchannel_logout_uri")
    bcl_sess = cfg.get("backchannel_logout_session_required")
    rev_ep = cfg.get("revocation_endpoint")
    if bcl_sess is False or (isinstance(bcl_uri, str) and bcl_uri.startswith("http://")) or (bcl_uri is None and rev_ep is None and "issuer" in cfg):
        ln = _find_key_line(raw_text, "backchannel_logout") if "backchannel_logout" in raw_text else _find_key_line(raw_text, "issuer")
        findings.append(_make_finding("OAUTH-019", file_path, ln, f"Logout/revocation gap (bcl_uri={bcl_uri!r}, bcl_session={bcl_sess}, revocation={rev_ep!r})"))

    # OAUTH-020: Wildcard scopes or missing PAR (RFC 9126)
    scopes = [str(s) for s in (cfg.get("scopes") or cfg.get("scopes_supported") or [])]
    has_wildcard_scope = any("*" in s for s in scopes)
    par_missing = cfg.get("require_pushed_authorization_requests") is False
    if has_wildcard_scope or par_missing:
        ln = _find_key_line(raw_text, "scopes") if has_wildcard_scope else _find_key_line(raw_text, "require_pushed_authorization_requests")
        findings.append(_make_finding("OAUTH-020", file_path, ln, f"Wildcard scope={has_wildcard_scope}, require_PAR={cfg.get('require_pushed_authorization_requests')}"))

    return findings


def audit_oauth21_text(text: str, file_path: str = "<memory>") -> list[AuditFinding]:
    """Audit an OAuth 2.1 / OIDC JSON configuration string for OAUTH-001..OAUTH-020."""
    if not text or not text.strip():
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict) and _is_oauth_document(data):
        return _audit_oauth_dict(data, text, file_path)
    return []


def audit_path(target: str | pathlib.Path) -> list[AuditFinding]:
    """Audit a single JSON file or recursively scan a directory of OAuth/OIDC configs."""
    p = pathlib.Path(target)
    if not p.exists():
        raise FileNotFoundError(f"Target path not found: {p}")
    files = [p] if p.is_file() else sorted(
        f for f in p.rglob("*")
        if f.is_file() and f.suffix.lower() in {".json"}
    )
    results: list[AuditFinding] = []
    for fpath in files:
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        results.extend(audit_oauth21_text(content, str(fpath)))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Book158 Pillar 2: OAuth 2.1 & OIDC Session Security Auditor (LS-83 / tool_158)"
    )
    parser.add_argument("target", help="OAuth 2.1 / OIDC JSON file or directory to audit")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args(argv)
    try:
        findings = audit_path(args.target)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps({"tool": TOOL_ID, "pillar": PILLAR_NAME, "count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.title} ({f.evidence})")
        print(f"Total findings ({TOOL_ID}): {len(findings)}")
    return 2 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
