#!/usr/bin/env python3
"""
Book 324 (Lab #115) — Production JWT, JWKS Key Rotation & Zero-Trust Token Defense
Static Configuration & Token Policy Auditor (18 Rules: JWT001-JWT018) + OASIS SARIF 2.1.0

Zero third-party dependencies (Python 3.11+ stdlib only).
Companion to LS-208 ($24) — JWT/JWKS KeyRotation, AlgorithmConfusion & ClockSkew Auth Shield Pro Kit.
MIT License | Laabe Studio (QuanTong Master Inc.)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

TOOL_NAME = "Laabe Studio JWT/JWKS Zero-Trust Token Defense Auditor (Book 324 / Lab #115)"
TOOL_VERSION = "2.26.0"

ALLOWED_ASYMMETRIC_ALGS: Set[str] = {"EdDSA", "ES256", "ES384", "ES512", "RS256", "PS256", "PS384"}
BANNED_ALGS: Set[str] = {"none", "None", "NONE", "HS256", "HS384", "HS512"}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 11,
    "MEDIUM": 6,
    "LOW": 3,
}

SARIF_LEVEL_MAP: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SENSITIVE_CLAIM_KEYS: Set[str] = {
    "password",
    "passwd",
    "ssn",
    "social_security_number",
    "credit_card",
    "pan",
    "cvv",
    "api_secret",
    "private_key",
    "client_secret",
}

WEAK_SECRET_LITERALS: Set[str] = {
    "secret",
    "changeme",
    "password",
    "jwt_secret",
    "supersecret",
    "test-secret",
    "default",
    "1234567890",
}

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "JWT001": {
        "name": "BanAlgNoneAndUnsignedTokens",
        "severity": "CRITICAL",
        "cwe": "CWE-347",
        "short": "Explicitly ban alg=none and empty-signature token acceptance",
        "remediation": "Disable unsigned/alg=none verification paths unconditionally and require a non-empty cryptographic signature.",
    },
    "JWT002": {
        "name": "AsymmetricAlgorithmAllowlistPinning",
        "severity": "CRITICAL",
        "cwe": "CWE-327",
        "short": "Pin asymmetric algorithms (EdDSA/ES256/RS256/PS256) to defeat RS256-to-HS256 confusion",
        "remediation": "Pin an explicit asymmetric algorithm allowlist per issuer and reject symmetric HS* algorithms on JWKS-verified endpoints.",
    },
    "JWT003": {
        "name": "BanHeaderKeyInjection",
        "severity": "CRITICAL",
        "cwe": "CWE-345",
        "short": "Reject untrusted embedded jwk/jku/x5u/x5c key parameters in JWT headers",
        "remediation": "Ignore and reject tokens carrying jwk, jku, x5u, or unpinned x5c headers; resolve keys solely from pinned JWKS.",
    },
    "JWT004": {
        "name": "StrictKidSanitizationAndLookup",
        "severity": "CRITICAL",
        "cwe": "CWE-89",
        "short": "Enforce strict alphanumeric kid regex allowlist before key lookup",
        "remediation": "Validate kid against ^[A-Za-z0-9._-]{4,64}$ before any cache, SQL, or file lookup to defeat SQLi and path traversal.",
    },
    "JWT005": {
        "name": "StrictIssuerAndAudienceValidation",
        "severity": "CRITICAL",
        "cwe": "CWE-287",
        "short": "Enforce exact iss and aud claim matching (ban wildcard or missing iss/aud)",
        "remediation": "Configure exact issuer URI and service-specific audience allowlists; reject wildcard or missing iss/aud claims.",
    },
    "JWT006": {
        "name": "BoundedAccessTokenTTLAndTemporalClaims",
        "severity": "HIGH",
        "cwe": "CWE-613",
        "short": "Bound access token TTL <= 900s (15m) and require exp, iat, and nbf claims",
        "remediation": "Keep access tokens short-lived (<= 900 seconds) and mandate exp, iat, and nbf validation on every request.",
    },
    "JWT007": {
        "name": "TightClockSkewTolerance",
        "severity": "HIGH",
        "cwe": "CWE-613",
        "short": "Bound clock-skew leeway <= 30 seconds",
        "remediation": "Synchronize host clocks via authenticated NTP/Chrony and cap JWT verification clock skew leeway to <= 30 seconds.",
    },
    "JWT008": {
        "name": "JtiReplayProtectionAndRevocation",
        "severity": "HIGH",
        "cwe": "CWE-294",
        "short": "Require unique jti claim with replay cache and revocation enforcement",
        "remediation": "Mandate unique jti identifiers on privileged/one-time tokens and check distributed replay/revocation lists.",
    },
    "JWT009": {
        "name": "RefreshTokenRotationAndReuseDetection",
        "severity": "CRITICAL",
        "cwe": "CWE-384",
        "short": "Enforce OAuth 2.1 refresh token rotation, reuse family revocation, and TTL <= 30d",
        "remediation": "Rotate refresh tokens on every use, revoke the entire token family upon reuse detection, and bound refresh TTL <= 30 days.",
    },
    "JWT010": {
        "name": "JwksZeroDowntimeRotationAndKeyStrength",
        "severity": "HIGH",
        "cwe": "CWE-326",
        "short": "Enforce dual-key JWKS grace window, <= 90d rotation cadence, and >= 2048-bit RSA / P-256 / Ed25519",
        "remediation": "Publish active + previous keys during rotation grace periods, rotate signing keys <= every 90 days, and forbid weak keys.",
    },
    "JWT011": {
        "name": "HardenedJwksFetchingAndNegativeCaching",
        "severity": "HIGH",
        "cwe": "CWE-918",
        "short": "Require HTTPS-only pinned JWKS URI, bounded cache TTL <= 300s, and unknown-kid rate limiting",
        "remediation": "Pin the JWKS HTTPS origin, bound cache TTL <= 300s, rate-limit unknown-kid refreshes, and fail closed on fetch failures.",
    },
    "JWT012": {
        "name": "ExplicitTokenTypeHeaderValidation",
        "severity": "HIGH",
        "cwe": "CWE-290",
        "short": "Enforce RFC 9068 typ=at+jwt / RFC 9449 typ=dpop+jwt to defeat token-type confusion",
        "remediation": "Validate explicit typ headers (at+jwt for access tokens) so ID tokens or logout tokens cannot be replayed as access tokens.",
    },
    "JWT013": {
        "name": "SenderConstrainedTokensDpopOrMtls",
        "severity": "HIGH",
        "cwe": "CWE-294",
        "short": "Enforce DPoP (cnf.jkt) or mTLS (cnf.x5t#S256) sender constraints for privileged APIs",
        "remediation": "Bind high-privilege access tokens to the client key via RFC 9449 DPoP or RFC 8705 mTLS certificate thumbprints.",
    },
    "JWT014": {
        "name": "ZeroSensitivePiiInUnencryptedJwtPayload",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "short": "Prohibit passwords, SSNs, raw PANs, or secrets in unencrypted JWS payload claims",
        "remediation": "Strip sensitive PII and secrets from Base64URL JWS claims; use opaque subject IDs or JWE encryption when required.",
    },
    "JWT015": {
        "name": "TransportAndCookieStorageHardening",
        "severity": "HIGH",
        "cwe": "CWE-1004",
        "short": "Enforce HttpOnly+Secure+SameSite cookies and ban JWTs in URL query strings or localStorage",
        "remediation": "Transmit JWTs via Authorization headers or HttpOnly/Secure/SameSite cookies; never put tokens in query strings or localStorage.",
    },
    "JWT016": {
        "name": "ZeroHardcodedOrWeakSigningSecrets",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "short": "Ban hardcoded signing secrets and weak HMAC keys (< 256 bits)",
        "remediation": "Load signing keys exclusively from KMS/HSM/Vault and enforce >= 256 bits of cryptographic entropy.",
    },
    "JWT017": {
        "name": "StrictCritHeaderExtensionEnforcement",
        "severity": "MEDIUM",
        "cwe": "CWE-345",
        "short": "Reject tokens containing unrecognized RFC 7515 crit header extensions",
        "remediation": "Enforce RFC 7515 section 4.1.11 by rejecting any JWT with critical header extensions not explicitly supported.",
    },
    "JWT018": {
        "name": "FailClosedMiddlewareAndHashedAuditLedger",
        "severity": "HIGH",
        "cwe": "CWE-778",
        "short": "Require fail-closed verification middleware and HMAC-SHA256 ledger logging token digests only",
        "remediation": "Fail closed on parser/JWKS faults, never log raw JWTs, and record SHA-256 token digests in an HMAC-chained ledger.",
    },
}


@dataclass(frozen=True)
class JwtAuditFinding:
    rule_id: str
    severity: str
    cwe: str
    message: str
    location: str
    remediation: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "cwe": self.cwe,
            "message": self.message,
            "location": self.location,
            "remediation": self.remediation,
        }


@dataclass
class JwtAuditReport:
    score: int
    passed: bool
    findings: List[JwtAuditFinding] = field(default_factory=list)
    rules_evaluated: int = 18
    config_fingerprint: str = ""

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "score": self.score,
            "passed": self.passed,
            "rules_evaluated": self.rules_evaluated,
            "config_fingerprint": self.config_fingerprint,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }


def _add(findings: List[JwtAuditFinding], rid: str, msg: str, loc: str) -> None:
    meta = RULE_CATALOG[rid]
    findings.append(
        JwtAuditFinding(
            rule_id=rid,
            severity=meta["severity"],
            cwe=meta["cwe"],
            message=msg,
            location=loc,
            remediation=meta["remediation"],
        )
    )


def audit_jwt_jwks_config(config: Dict[str, Any]) -> JwtAuditReport:
    """
    Audit a production JWT/JWKS authentication and token-defense architecture against JWT001-JWT018.
    Fail-closed on non-dict input.
    """
    if not isinstance(config, dict):
        findings: List[JwtAuditFinding] = []
        _add(findings, "JWT018", "Malformed non-dictionary JWT config rejected fail-closed.", "root")
        return JwtAuditReport(score=0, passed=False, findings=findings, config_fingerprint="invalid")

    canonical = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fp = hashlib.sha256(canonical).hexdigest()[:16]
    findings = []

    verif = config.get("verification") if isinstance(config.get("verification"), dict) else {}
    claims = config.get("claims") if isinstance(config.get("claims"), dict) else {}
    refresh = config.get("refresh_tokens") if isinstance(config.get("refresh_tokens"), dict) else {}
    jwks = config.get("jwks") if isinstance(config.get("jwks"), dict) else {}
    transport = config.get("transport") if isinstance(config.get("transport"), dict) else {}
    secrets = config.get("secrets") if isinstance(config.get("secrets"), dict) else {}
    audit_cfg = config.get("audit_ledger") if isinstance(config.get("audit_ledger"), dict) else {}

    # JWT001: Ban alg=none & empty signatures
    if bool(verif.get("allow_alg_none", False)) or bool(verif.get("allow_empty_signature", False)):
        _add(findings, "JWT001", "Verifier allows alg=none or unsigned JWT acceptance.", "verification.allow_alg_none")

    # JWT002: Strict asymmetric algorithm allowlist
    algs = verif.get("allowed_algorithms", [])
    if not isinstance(algs, list) or len(algs) == 0:
        _add(findings, "JWT002", "No explicit asymmetric algorithm allowlist configured.", "verification.allowed_algorithms")
    else:
        bad_algs = [str(a) for a in algs if str(a) not in ALLOWED_ASYMMETRIC_ALGS]
        if bad_algs:
            _add(findings, "JWT002", f"Disallowed or symmetric algorithm(s) in allowlist: {bad_algs}.", "verification.allowed_algorithms")

    # JWT003: Ban jwk/jku/x5u/x5c header injection
    if not bool(verif.get("reject_embedded_jwk", False)) or not bool(verif.get("reject_jku_x5u_headers", False)):
        _add(findings, "JWT003", "Embedded jwk or remote jku/x5u/x5c headers are not strictly rejected.", "verification.reject_embedded_jwk")

    # JWT004: Strict kid sanitization
    kid_pattern = str(verif.get("kid_regex", "")).strip()
    if not bool(verif.get("strict_kid_sanitization", False)) or not kid_pattern:
        _add(findings, "JWT004", "Strict kid allowlist sanitization is disabled.", "verification.strict_kid_sanitization")

    # JWT005: Strict iss & aud exact validation
    issuers = claims.get("allowed_issuers", [])
    audiences = claims.get("allowed_audiences", [])
    if (
        not bool(claims.get("require_exact_iss", False))
        or not bool(claims.get("require_exact_aud", False))
        or not isinstance(issuers, list)
        or not issuers
        or any(str(x).strip() in {"*", ""} or not str(x).startswith("https://") for x in issuers)
        or not isinstance(audiences, list)
        or not audiences
        or any(str(x).strip() in {"*", ""} for x in audiences)
    ):
        _add(findings, "JWT005", "Exact HTTPS issuer and non-wildcard audience validation not enforced.", "claims.allowed_issuers")

    # JWT006: Bounded access token TTL <= 900s + exp/iat/nbf
    access_ttl = int(claims.get("max_access_ttl_seconds", 99999) or 99999)
    req_temporal = bool(claims.get("require_exp", False)) and bool(claims.get("require_iat", False)) and bool(claims.get("require_nbf", False))
    if access_ttl <= 0 or access_ttl > 900 or not req_temporal:
        _add(findings, "JWT006", f"Access token TTL ({access_ttl}s) > 900s or exp/iat/nbf not all required.", "claims.max_access_ttl_seconds")

    # JWT007: Tight clock skew <= 30s
    skew = int(verif.get("clock_skew_seconds", 999) if verif.get("clock_skew_seconds") is not None else 999)
    if skew < 0 or skew > 30:
        _add(findings, "JWT007", f"Clock skew leeway ({skew}s) must be between 0 and 30 seconds.", "verification.clock_skew_seconds")

    # JWT008: jti replay protection & revocation
    if not bool(claims.get("require_jti", False)) or not bool(verif.get("jti_replay_cache_enabled", False)):
        _add(findings, "JWT008", "Unique jti requirement or distributed replay/revocation cache disabled.", "claims.require_jti")

    # JWT009: Refresh token rotation + reuse detection + TTL <= 30d
    rot = bool(refresh.get("rotation_enabled", False))
    reuse_rev = bool(refresh.get("revoke_family_on_reuse", False))
    ref_days = int(refresh.get("max_ttl_days", 999) or 999)
    if not rot or not reuse_rev or ref_days <= 0 or ref_days > 30:
        _add(findings, "JWT009", f"Refresh token defense weak (rotation={rot}, family_revoke={reuse_rev}, ttl={ref_days}d).", "refresh_tokens.rotation_enabled")

    # JWT010: Dual-key JWKS rotation & key strength
    rot_days = int(jwks.get("rotation_cadence_days", 999) or 999)
    grace_hrs = int(jwks.get("grace_window_hours", 0) or 0)
    rsa_bits = int(jwks.get("min_rsa_bits", 0) or 0)
    kty = str(jwks.get("primary_kty", "")).upper()
    key_strong = (kty in {"OKP", "EC"}) or (kty == "RSA" and rsa_bits >= 2048)
    if rot_days <= 0 or rot_days > 90 or grace_hrs < 24 or not key_strong:
        _add(findings, "JWT010", f"JWKS key rotation/strength invalid (cadence={rot_days}d, grace={grace_hrs}h, kty={kty}, rsa_bits={rsa_bits}).", "jwks.rotation_cadence_days")

    # JWT011: Hardened JWKS fetching & negative caching
    jwks_uri = str(jwks.get("uri", "")).strip()
    cache_ttl = int(jwks.get("cache_ttl_seconds", 9999) or 9999)
    neg_rl = bool(jwks.get("unknown_kid_rate_limit_enabled", False))
    fail_closed_jwks = bool(jwks.get("fail_closed_on_fetch_error", False))
    if not jwks_uri.startswith("https://") or cache_ttl <= 0 or cache_ttl > 300 or not neg_rl or not fail_closed_jwks:
        _add(findings, "JWT011", "JWKS fetch policy lacks HTTPS pinning, <= 300s cache TTL, unknown-kid rate limit, or fail-closed guard.", "jwks.uri")

    # JWT012: Explicit typ header validation (RFC 9068)
    req_typ = str(verif.get("required_typ", "")).strip().lower()
    if req_typ not in {"at+jwt", "application/at+jwt"}:
        _add(findings, "JWT012", f"Missing RFC 9068 explicit typ validation ('{req_typ or 'none'}').", "verification.required_typ")

    # JWT013: Sender-constrained tokens (DPoP or mTLS)
    sc_mode = str(verif.get("sender_constraint_mode", "none")).strip().lower()
    if sc_mode not in {"dpop", "mtls", "dpop_or_mtls"}:
        _add(findings, "JWT013", f"Privileged APIs lack sender-constrained DPoP/mTLS binding ('{sc_mode}').", "verification.sender_constraint_mode")

    # JWT014: Zero sensitive PII in unencrypted JWT payload
    sample_claims = claims.get("payload_claim_keys", [])
    if isinstance(sample_claims, list):
        pii_hits = [str(k) for k in sample_claims if str(k).lower() in SENSITIVE_CLAIM_KEYS]
        if pii_hits:
            _add(findings, "JWT014", f"Sensitive PII/secret claim key(s) present in JWS payload: {pii_hits}.", "claims.payload_claim_keys")
    if not bool(claims.get("pii_redaction_enforced", False)):
        _add(findings, "JWT014", "Automated payload PII-leak guard is not enabled.", "claims.pii_redaction_enforced")

    # JWT015: Cookie & transport hardening
    http_only = bool(transport.get("cookie_httponly", False))
    secure = bool(transport.get("cookie_secure", False))
    same_site = str(transport.get("cookie_samesite", "")).strip().lower()
    allow_query = bool(transport.get("allow_token_in_query_string", False))
    allow_ls = bool(transport.get("allow_localstorage_storage", False))
    if not (http_only and secure and same_site in {"strict", "lax"}) or allow_query or allow_ls:
        _add(findings, "JWT015", "Cookie/transport hardening weak or query-string/localStorage JWT storage permitted.", "transport.cookie_httponly")

    # JWT016: Zero hardcoded or weak signing secrets
    kms_backed = bool(secrets.get("kms_or_hsm_backed", False))
    hardcoded = bool(secrets.get("hardcoded_secret_detected", False))
    min_bits = int(secrets.get("min_secret_entropy_bits", 0) or 0)
    lit = str(secrets.get("signing_secret_literal", "")).strip().lower()
    if not kms_backed or hardcoded or min_bits < 256 or (lit and (lit in WEAK_SECRET_LITERALS or len(lit) < 32)):
        _add(findings, "JWT016", "Signing keys must be KMS/HSM-backed with >= 256-bit entropy and zero hardcoded literals.", "secrets.kms_or_hsm_backed")

    # JWT017: Strict crit header enforcement
    if not bool(verif.get("enforce_rfc7515_crit", False)):
        _add(findings, "JWT017", "RFC 7515 critical header ('crit') rejection for unknown extensions is disabled.", "verification.enforce_rfc7515_crit")

    # JWT018: Fail-closed middleware & hashed HMAC audit ledger
    fc = bool(audit_cfg.get("fail_closed_middleware", False))
    hmac_en = bool(audit_cfg.get("hmac_ledger_enabled", False))
    log_raw = bool(audit_cfg.get("log_raw_tokens", False))
    if not fc or not hmac_en or log_raw:
        _add(findings, "JWT018", f"Audit/fail-closed guard weak (fail_closed={fc}, hmac={hmac_en}, log_raw_tokens={log_raw}).", "audit_ledger.hmac_ledger_enabled")

    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings)
    score = max(0, 100 - penalty)
    has_blocking = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    return JwtAuditReport(
        score=score,
        passed=(not has_blocking and len(findings) == 0),
        findings=findings,
        rules_evaluated=len(RULE_CATALOG),
        config_fingerprint=fp,
    )


def build_sarif_report(report: JwtAuditReport, artifact_uri: str = "jwt_jwks_policy.json") -> Dict[str, Any]:
    rules_meta = []
    for rid in sorted(RULE_CATALOG.keys()):
        meta = RULE_CATALOG[rid]
        rules_meta.append(
            {
                "id": rid,
                "name": meta["name"],
                "shortDescription": {"text": meta["short"]},
                "help": {"text": meta["remediation"]},
                "properties": {
                    "security-severity": "9.6" if meta["severity"] == "CRITICAL" else "7.8" if meta["severity"] == "HIGH" else "5.2",
                    "tags": ["jwt", "jwks", "oauth2", "zero-trust", meta["cwe"]],
                },
            }
        )

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"fullyQualifiedName": f.location}],
                    }
                ],
                "properties": {"cwe": f.cwe, "severity": f.severity},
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
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


def sample_hardened_jwt_config() -> Dict[str, Any]:
    return {
        "verification": {
            "allow_alg_none": False,
            "allow_empty_signature": False,
            "allowed_algorithms": ["EdDSA", "ES256"],
            "reject_embedded_jwk": True,
            "reject_jku_x5u_headers": True,
            "strict_kid_sanitization": True,
            "kid_regex": r"^[A-Za-z0-9._-]{4,64}$",
            "clock_skew_seconds": 15,
            "jti_replay_cache_enabled": True,
            "required_typ": "at+jwt",
            "sender_constraint_mode": "dpop",
            "enforce_rfc7515_crit": True,
        },
        "claims": {
            "require_exact_iss": True,
            "require_exact_aud": True,
            "allowed_issuers": ["https://auth.laabe-studio.example"],
            "allowed_audiences": ["https://api.laabe-studio.example/v2"],
            "max_access_ttl_seconds": 600,
            "require_exp": True,
            "require_iat": True,
            "require_nbf": True,
            "require_jti": True,
            "payload_claim_keys": ["sub", "iss", "aud", "exp", "iat", "nbf", "jti", "scope", "cnf"],
            "pii_redaction_enforced": True,
        },
        "refresh_tokens": {
            "rotation_enabled": True,
            "revoke_family_on_reuse": True,
            "max_ttl_days": 14,
        },
        "jwks": {
            "uri": "https://auth.laabe-studio.example/.well-known/jwks.json",
            "primary_kty": "OKP",
            "min_rsa_bits": 3072,
            "rotation_cadence_days": 60,
            "grace_window_hours": 72,
            "cache_ttl_seconds": 180,
            "unknown_kid_rate_limit_enabled": True,
            "fail_closed_on_fetch_error": True,
        },
        "transport": {
            "cookie_httponly": True,
            "cookie_secure": True,
            "cookie_samesite": "Strict",
            "allow_token_in_query_string": False,
            "allow_localstorage_storage": False,
        },
        "secrets": {
            "kms_or_hsm_backed": True,
            "hardcoded_secret_detected": False,
            "min_secret_entropy_bits": 256,
        },
        "audit_ledger": {
            "fail_closed_middleware": True,
            "hmac_ledger_enabled": True,
            "log_raw_tokens": False,
        },
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=TOOL_NAME)
    parser.add_argument("--input", type=str, help="Path to JSON JWT/JWKS policy manifest")
    parser.add_argument("--demo", action="store_true", help="Run hardened baseline demo")
    parser.add_argument("--sarif", type=str, help="Write OASIS SARIF 2.1.0 report to file")
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout")
    args = parser.parse_args(argv)

    if args.demo:
        cfg = sample_hardened_jwt_config()
        uri = "demo_hardened_jwt_policy.json"
    elif args.input:
        p = Path(args.input)
        cfg = json.loads(p.read_text(encoding="utf-8"))
        uri = p.name
    else:
        parser.print_help()
        return 2

    report = audit_jwt_jwks_config(cfg)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(build_sarif_report(report, uri), indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"{TOOL_NAME} | Score: {report.score}/100 | Passed: {report.passed} | Findings: {len(report.findings)}")
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
