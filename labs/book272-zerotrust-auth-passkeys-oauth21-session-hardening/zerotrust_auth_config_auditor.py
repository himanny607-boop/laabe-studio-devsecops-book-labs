#!/usr/bin/env python3
"""
Book272 Companion Lab -- Zero-Trust Auth, Passkeys, OAuth 2.1 & Session Config Auditor (ZTA001-ZTA018).
Zero-dependency Python 3.11+ static security auditor for OAuth 2.1 / OIDC / WebAuthn / JWT / Session policies.
Exports JSON security scorecards and OASIS SARIF 2.1.0 reports.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any

TOOL_NAME = "laabe-zerotrust-auth-auditor"
TOOL_VERSION = "2.13.0"

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 12,
    "MEDIUM": 6,
    "LOW": 2,
}

SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

RULE_CATALOG: dict[str, dict[str, str]] = {
    "ZTA001": {
        "severity": "CRITICAL",
        "title": "Prohibited OAuth 2.0 Implicit or ROPC Grant Enabled",
        "remediation": "Disable implicit (response_type=token) and password (ROPC) grants; use OAuth 2.1 Authorization Code + PKCE.",
    },
    "ZTA002": {
        "severity": "CRITICAL",
        "title": "PKCE Missing or Weak plain Method Allowed",
        "remediation": "Enforce require_pkce=true and restrict pkce_methods strictly to ['S256'].",
    },
    "ZTA003": {
        "severity": "CRITICAL",
        "title": "Wildcard or Non-Exact OAuth redirect_uri Matching",
        "remediation": "Require exact string matching for redirect_uris and reject '*' wildcards or open redirect patterns.",
    },
    "ZTA004": {
        "severity": "CRITICAL",
        "title": "JWT Algorithm Confusion or alg=none Accepted",
        "remediation": "Pin explicit asymmetric allowlist (e.g. ES256/EdDSA/RS256); never accept 'none' or mix HS256 with public keys.",
    },
    "ZTA005": {
        "severity": "HIGH",
        "title": "Excessive Access Token Lifetime (> 900s)",
        "remediation": "Cap access_token_ttl_s <= 900 seconds (5-15 min) and rely on rotated refresh tokens for continuity.",
    },
    "ZTA006": {
        "severity": "CRITICAL",
        "title": "Refresh Tokens Lack Rotation & Reuse-Detection Family Revocation",
        "remediation": "Enable refresh_token_rotation=true and refresh_reuse_family_revocation=true for all public/SPA/mobile clients.",
    },
    "ZTA007": {
        "severity": "HIGH",
        "title": "Missing Sender-Constrained Tokens (DPoP RFC 9449 or mTLS RFC 8705)",
        "remediation": "Require DPoP proof-of-possession or mTLS certificate binding for high-privilege API access tokens.",
    },
    "ZTA008": {
        "severity": "HIGH",
        "title": "Insecure Session Cookie Attributes",
        "remediation": "Enforce HttpOnly=true, Secure=true, SameSite=Lax/Strict, and __Host- prefix on session cookies.",
    },
    "ZTA009": {
        "severity": "HIGH",
        "title": "Permissive Wildcard CORS With Credentials or Missing CSRF Defense",
        "remediation": "Never pair Access-Control-Allow-Origin='*' with allow_credentials=true; enforce Origin/CSRF validation.",
    },
    "ZTA010": {
        "severity": "CRITICAL",
        "title": "Weak WebAuthn / Passkey Verification Policy",
        "remediation": "Require userVerification='required', strict rpId pinning, exact origin validation, and >= 32-byte single-use challenges.",
    },
    "ZTA011": {
        "severity": "HIGH",
        "title": "Missing WebAuthn signCount Clone Anomaly Monitoring",
        "remediation": "Enable sign_count_clone_detection=true while accounting for synced passkeys (BE/BS flags with signCount=0).",
    },
    "ZTA012": {
        "severity": "HIGH",
        "title": "Weak Password Hashing Algorithm on Fallback Accounts",
        "remediation": "Use Argon2id (>=19 MiB, t>=2, p>=1) or scrypt for any legacy password fallback; ban MD5/SHA1/SHA256/bcrypt<10.",
    },
    "ZTA013": {
        "severity": "HIGH",
        "title": "Missing Step-Up Auth (AAL3 / Fresh Passkey) on Sensitive Actions",
        "remediation": "Require fresh WebAuthn/Passkey step-up (max_auth_age <= 300s) for MFA reset, payouts, email/key changes.",
    },
    "ZTA014": {
        "severity": "MEDIUM",
        "title": "Missing Strict JWT Claims Validation or Excessive Clock Skew",
        "remediation": "Enforce iss, aud, exp, nbf, sub validation and cap clock_skew_s <= 60 seconds.",
    },
    "ZTA015": {
        "severity": "HIGH",
        "title": "Session Fixation Risk or Missing Idle/Absolute Timeouts",
        "remediation": "Rotate session_id on login/privilege escalation and enforce both idle_timeout_s and absolute_timeout_s.",
    },
    "ZTA016": {
        "severity": "MEDIUM",
        "title": "Missing Emergency Token/Session Revocation Kill-Switch",
        "remediation": "Implement back-channel logout and indexed jti/session denylist for sub-second compromise containment.",
    },
    "ZTA017": {
        "severity": "HIGH",
        "title": "Missing Rate Limiting or Non-Constant-Time Secret Comparison",
        "remediation": "Enforce adaptive auth rate limits and hmac.compare_digest() for all tokens, CSRF values, and secrets.",
    },
    "ZTA018": {
        "severity": "MEDIUM",
        "title": "Tokens Exposed in Query Strings or Unredacted Audit Logs",
        "remediation": "Prohibit access_token in URL query parameters and redact Authorization/Cookie headers in telemetry.",
    },
}


@dataclass(frozen=True)
class AuthFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    source: str
    path: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _add(
    findings: list[AuthFinding],
    rule_id: str,
    message: str,
    source: str,
    path: str,
) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        AuthFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            message=message,
            source=source,
            path=path,
            remediation=meta["remediation"],
        )
    )


def audit_zerotrust_auth_config(
    cfg: dict[str, Any],
    *,
    source_name: str = "auth_policy.json",
) -> list[AuthFinding]:
    """Deterministically audit an OAuth 2.1 / Passkeys / Session policy dict across ZTA001-ZTA018."""
    findings: list[AuthFinding] = []
    oauth = cfg.get("oauth21", {})
    jwt_cfg = cfg.get("jwt", {})
    webauthn = cfg.get("webauthn", {})
    session = cfg.get("session", {})
    security = cfg.get("security", {})

    # ZTA001: Implicit / ROPC prohibited
    grants = {str(g).lower() for g in oauth.get("grant_types", [])}
    resp_types = {str(r).lower() for r in oauth.get("response_types", [])}
    if "implicit" in grants or "password" in grants or "token" in resp_types:
        _add(
            findings,
            "ZTA001",
            f"Legacy grant/response types detected (grants={sorted(grants)}, response_types={sorted(resp_types)}).",
            source_name,
            "oauth21.grant_types",
        )

    # ZTA002: Mandatory PKCE S256
    require_pkce = bool(oauth.get("require_pkce", False))
    pkce_methods = [str(m).upper() for m in oauth.get("pkce_methods", [])]
    if not require_pkce or pkce_methods != ["S256"]:
        _add(
            findings,
            "ZTA002",
            f"PKCE must be required with S256 only (require_pkce={require_pkce}, methods={pkce_methods}).",
            source_name,
            "oauth21.pkce_methods",
        )

    # ZTA003: Exact redirect_uri matching
    exact_match = bool(oauth.get("exact_redirect_uri_matching", False))
    redirect_uris = [str(u) for u in oauth.get("redirect_uris", [])]
    has_wildcard = any("*" in u or u.startswith("http://") and "localhost" not in u and "127.0.0.1" not in u for u in redirect_uris)
    if not exact_match or has_wildcard or not redirect_uris:
        _add(
            findings,
            "ZTA003",
            "redirect_uri matching must be exact with HTTPS URIs and zero '*' wildcards.",
            source_name,
            "oauth21.redirect_uris",
        )

    # ZTA004: JWT alg=none / algorithm confusion
    allowed_algs = [str(a) for a in jwt_cfg.get("allowed_algs", [])]
    algs_lower = [a.lower() for a in allowed_algs]
    has_hs = any(a.startswith("hs") for a in algs_lower)
    has_asym = any(a.startswith(("rs", "es", "ps", "ed")) for a in algs_lower)
    if not allowed_algs or "none" in algs_lower or (has_hs and has_asym):
        _add(
            findings,
            "ZTA004",
            f"Unsafe JWT allowed_algs={allowed_algs}: ban 'none' and never mix symmetric HS* with asymmetric public keys.",
            source_name,
            "jwt.allowed_algs",
        )

    # ZTA005: Access token TTL <= 900s
    at_ttl = int(jwt_cfg.get("access_token_ttl_s", 3600))
    if at_ttl <= 0 or at_ttl > 900:
        _add(
            findings,
            "ZTA005",
            f"access_token_ttl_s={at_ttl}s exceeds 900s Zero-Trust maximum.",
            source_name,
            "jwt.access_token_ttl_s",
        )

    # ZTA006: Refresh token rotation & reuse family revocation
    if not oauth.get("refresh_token_rotation", False) or not oauth.get("refresh_reuse_family_revocation", False):
        _add(
            findings,
            "ZTA006",
            "Refresh tokens must enable both rotation and reuse-detection family revocation.",
            source_name,
            "oauth21.refresh_token_rotation",
        )

    # ZTA007: Sender-constrained tokens (DPoP or mTLS)
    sender_mode = str(oauth.get("sender_constrained", "none")).lower()
    if sender_mode not in ("dpop", "mtls", "dpop+mtls"):
        _add(
            findings,
            "ZTA007",
            f"sender_constrained='{sender_mode}' leaves bearer tokens vulnerable to replay if exfiltrated.",
            source_name,
            "oauth21.sender_constrained",
        )

    # ZTA008: Hardened session cookies
    cookie = session.get("cookie", {})
    same_site = str(cookie.get("same_site", "")).lower()
    cookie_name = str(cookie.get("name", ""))
    if (
        not cookie.get("http_only", False)
        or not cookie.get("secure", False)
        or same_site not in ("lax", "strict")
        or not cookie_name.startswith("__Host-")
    ):
        _add(
            findings,
            "ZTA008",
            "Session cookie missing __Host- prefix, HttpOnly, Secure, or SameSite=Lax/Strict.",
            source_name,
            "session.cookie",
        )

    # ZTA009: CORS wildcard + credentials / CSRF defense
    cors_origins = [str(o) for o in security.get("cors_allowed_origins", [])]
    cors_creds = bool(security.get("cors_allow_credentials", False))
    csrf_enabled = bool(security.get("csrf_protection", False))
    if (cors_creds and "*" in cors_origins) or not csrf_enabled:
        _add(
            findings,
            "ZTA009",
            "CORS wildcard with credentials or missing CSRF Origin/token protection detected.",
            source_name,
            "security.cors_allowed_origins",
        )

    # ZTA010: WebAuthn / Passkey verification strictness
    uv = str(webauthn.get("user_verification", "discouraged")).lower()
    rp_id = str(webauthn.get("rp_id", "")).strip()
    challenge_bytes = int(webauthn.get("challenge_bytes", 0))
    if uv != "required" or not rp_id or challenge_bytes < 32 or not webauthn.get("strict_origin_check", False):
        _add(
            findings,
            "ZTA010",
            f"Weak WebAuthn policy (uv={uv}, rp_id='{rp_id}', challenge_bytes={challenge_bytes}).",
            source_name,
            "webauthn",
        )

    # ZTA011: WebAuthn signCount clone anomaly detection
    if not webauthn.get("sign_count_clone_detection", False):
        _add(
            findings,
            "ZTA011",
            "WebAuthn signCount clone/rollback anomaly detection is disabled.",
            source_name,
            "webauthn.sign_count_clone_detection",
        )

    # ZTA012: Password fallback hashing strength
    pw_hash = str(security.get("password_hash_alg", "argon2id")).lower()
    pw_cost = int(security.get("password_hash_cost", 12))
    weak_algs = {"md5", "sha1", "sha256", "sha512", "plaintext"}
    if pw_hash in weak_algs or (pw_hash == "bcrypt" and pw_cost < 10) or pw_hash not in ("argon2id", "scrypt", "bcrypt", "none"):
        _add(
            findings,
            "ZTA012",
            f"Weak password hashing config (alg={pw_hash}, cost={pw_cost}); use Argon2id or scrypt.",
            source_name,
            "security.password_hash_alg",
        )

    # ZTA013: Step-up authentication for sensitive operations
    step_up_age = int(security.get("step_up_max_age_s", 99999))
    if not security.get("require_step_up_passkey", False) or step_up_age > 300 or step_up_age <= 0:
        _add(
            findings,
            "ZTA013",
            f"Sensitive operations lack fresh Passkey/AAL3 step-up (max_age={step_up_age}s).",
            source_name,
            "security.require_step_up_passkey",
        )

    # ZTA014: Strict JWT claims & bounded clock skew
    required_claims = {str(c).lower() for c in jwt_cfg.get("required_claims", [])}
    skew = int(jwt_cfg.get("clock_skew_s", 300))
    if not {"iss", "aud", "exp", "nbf", "sub"}.issubset(required_claims) or skew > 60 or skew < 0:
        _add(
            findings,
            "ZTA014",
            f"JWT claims validation incomplete ({sorted(required_claims)}) or clock_skew_s={skew}s > 60s.",
            source_name,
            "jwt.required_claims",
        )

    # ZTA015: Session fixation rotation + idle/absolute timeouts
    idle_s = int(session.get("idle_timeout_s", 0))
    abs_s = int(session.get("absolute_timeout_s", 0))
    if (
        not session.get("rotate_id_on_auth", False)
        or idle_s <= 0
        or idle_s > 3600
        or abs_s <= 0
        or abs_s > 86400
    ):
        _add(
            findings,
            "ZTA015",
            f"Session missing rotate_id_on_auth or bounded idle ({idle_s}s <=3600) / absolute ({abs_s}s <=86400) timeouts.",
            source_name,
            "session",
        )

    # ZTA016: Back-channel logout & jti revocation denylist
    if not session.get("backchannel_logout", False) or not jwt_cfg.get("jti_denylist_enabled", False):
        _add(
            findings,
            "ZTA016",
            "Missing back-channel logout or emergency jti denylist kill-switch.",
            source_name,
            "session.backchannel_logout",
        )

    # ZTA017: Rate limiting & constant-time compare
    if not security.get("adaptive_rate_limit", False) or not security.get("constant_time_secret_compare", False):
        _add(
            findings,
            "ZTA017",
            "Missing adaptive brute-force rate limiting or constant-time secret comparison.",
            source_name,
            "security.adaptive_rate_limit",
        )

    # ZTA018: Token URL exposure / unredacted logs
    if oauth.get("allow_token_in_query", False) or not security.get("redact_auth_logs", False):
        _add(
            findings,
            "ZTA018",
            "Tokens allowed in URL query string or Authorization/Cookie log redaction disabled.",
            source_name,
            "oauth21.allow_token_in_query",
        )

    return findings


def compute_security_score(findings: list[AuthFinding]) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(f.severity, 2)
    score = max(0, 100 - penalty)
    if counts["CRITICAL"] > 0 or score < 60:
        grade = "F"
    elif counts["HIGH"] > 0 or score < 75:
        grade = "C" if score >= 70 else "D"
    elif score < 90:
        grade = "B"
    else:
        grade = "A"
    release_blocked = counts["CRITICAL"] > 0 or counts["HIGH"] > 0 or score < 80
    return {
        "score": score,
        "grade": grade,
        "release_blocked": release_blocked,
        "total_findings": len(findings),
        "severity_counts": counts,
    }


def export_sarif_2_1_0(findings: list[AuthFinding]) -> dict[str, Any]:
    rules = []
    for rid, meta in sorted(RULE_CATALOG.items()):
        rules.append(
            {
                "id": rid,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
                "properties": {"severity": meta["severity"], "tags": ["zero-trust", "oauth21", "passkeys", "auth"]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP[f.severity],
                "message": {"text": f"[{f.path}] {f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "configPath": f.path},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def format_json_report(findings: list[AuthFinding]) -> str:
    return json.dumps(
        {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "scorecard": compute_security_score(findings),
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
        sort_keys=True,
    )
