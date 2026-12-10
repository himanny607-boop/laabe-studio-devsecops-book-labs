#!/usr/bin/env python3
"""
Cloud WAF (AWS WAFv2 / Cloudflare / ModSecurity), JWT/JWKS & Browser Header Auditor.

Zero-dependency Python 3 standard-library auditor implementing 15 deterministic
rules (WAF-001 through WAF-015) aligned with Laabe Studio LS-141 (API Gateway
& Cloud WAF Policy Guard Pro, GW016-GW028).

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 -B cloud_waf_jwt_policy_auditor.py \
        --config waf_policy.json --fail-on HIGH --json
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SAFE_ASYMMETRIC_ALGS = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}
SYMMETRIC_ALGS = {"HS256", "HS384", "HS512"}
REQUIRED_REDACTED_FIELDS = {"authorization", "cookie", "x-api-key"}
FORBIDDEN_HTTP_METHODS = {"TRACE", "TRACK", "DEBUG"}

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "WAF-001": {
        "title": "WAF Engine or Critical Managed Ruleset Running in Detection-Only / COUNT Mode",
        "severity": "CRITICAL",
        "cwe": "CWE-693",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW016",
        "remediation": (
            "Switch WAF default/rule actions from COUNT/DetectionOnly/LOG to BLOCK/On on "
            "all production ingress WebACLs and Coraza/ModSecurity deployments."
        ),
    },
    "WAF-002": {
        "title": "Missing OWASP Core Rule Set (CRS) or Managed Injection Rulesets",
        "severity": "CRITICAL",
        "cwe": "CWE-89",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW017",
        "remediation": (
            "Attach OWASP CRS / AWSManagedRulesCommonRuleSet + SQLiRuleSet or Cloudflare "
            "Managed Ruleset with enforced anomaly threshold <= 5."
        ),
    },
    "WAF-003": {
        "title": "WAF Oversize Body/Header Handling Configured to CONTINUE Instead of BLOCK",
        "severity": "HIGH",
        "cwe": "CWE-436",
        "owasp_api": "API4:2023",
        "ls141_ref": "GW018",
        "remediation": (
            "Configure OversizeHandling=MATCH (block) for request bodies, headers, and URIs "
            "to prevent >8KB/16KB/64KB payload padding from bypassing WAF inspection."
        ),
    },
    "WAF-004": {
        "title": "Request Body / JSON / XML Inspection Disabled on API WAF",
        "severity": "HIGH",
        "cwe": "CWE-20",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW019",
        "remediation": (
            "Enable SecRequestBodyAccess On and structured JSON/XML body parsing in AWS WAFv2, "
            "Cloudflare WAF, or ModSecurity so API payloads undergo full rule evaluation."
        ),
    },
    "WAF-005": {
        "title": "Missing or Excessively Permissive Edge Rate-Based DDoS Protection Rule",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "owasp_api": "API4:2023",
        "ls141_ref": "GW020",
        "remediation": (
            "Deploy an edge RateBasedStatement (AWS WAFv2) or Cloudflare Rate Limiting rule "
            "with realistic per-IP/session thresholds (<= 2,000 req/5min on auth/API routes)."
        ),
    },
    "WAF-006": {
        "title": "Missing Automated Bot Defense and Credential-Stuffing Controls",
        "severity": "MEDIUM",
        "cwe": "CWE-799",
        "owasp_api": "API6:2023",
        "ls141_ref": "GW021",
        "remediation": (
            "Enable Bot Control / Known Bad Inputs rulesets and behavioral anomaly scoring on "
            "login, signup, password-reset, and checkout routes."
        ),
    },
    "WAF-007": {
        "title": "Overly Broad WAF IP Allowlist or Unauthenticated Bypass Header Detected",
        "severity": "HIGH",
        "cwe": "CWE-288",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW022",
        "remediation": (
            "Remove 0.0.0.0/0 or /8 bypass CIDRs and eliminate static header-based WAF bypasses "
            "(e.g., X-Bypass-WAF); authenticate trusted scanners via mTLS or signed origin tokens."
        ),
    },
    "WAF-008": {
        "title": "JWT Policy Allows alg=none, Unpinned Algorithms, or Asymmetric/Symmetric Confusion",
        "severity": "CRITICAL",
        "cwe": "CWE-347",
        "owasp_api": "API2:2023",
        "ls141_ref": "GW023",
        "remediation": (
            "Pin allowed_algorithms explicitly to a single asymmetric family (e.g., ['RS256'] or "
            "['ES256']), reject alg=none, and never mix HS* and RS*/ES* in one verifier."
        ),
    },
    "WAF-009": {
        "title": "JWT Signature Verification Disabled or Mandatory Claims (iss/aud/exp) Unchecked",
        "severity": "CRITICAL",
        "cwe": "CWE-345",
        "owasp_api": "API2:2023",
        "ls141_ref": "GW024",
        "remediation": (
            "Require verify_signature=true, enforce exp/nbf checks with bounded clock_skew <= 60s, "
            "and pin exact expected issuer (iss) and audience (aud) values."
        ),
    },
    "WAF-010": {
        "title": "Insecure JWKS Retrieval (Plaintext HTTP, Unbounded Cache, or Untrusted jku/jwk)",
        "severity": "HIGH",
        "cwe": "CWE-347",
        "owasp_api": "API2:2023",
        "ls141_ref": "GW025",
        "remediation": (
            "Serve JWKS exclusively over HTTPS from pinned IdP hosts, bound cache TTL (60s-3600s), "
            "and strictly reject untrusted jku, x5u, and embedded jwk JWT headers."
        ),
    },
    "WAF-011": {
        "title": "Missing or Weak Strict-Transport-Security (HSTS) Response Header",
        "severity": "HIGH",
        "cwe": "CWE-523",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW026",
        "remediation": (
            "Emit 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' "
            "on all HTTPS responses."
        ),
    },
    "WAF-012": {
        "title": "Missing or Unsafe Content-Security-Policy (CSP) Response Header",
        "severity": "HIGH",
        "cwe": "CWE-1021",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW027",
        "remediation": (
            "Enforce a strict CSP without 'unsafe-inline', 'unsafe-eval', or wildcard '*' in "
            "script-src/default-src (for pure JSON APIs use default-src 'none'; frame-ancestors 'none')."
        ),
    },
    "WAF-013": {
        "title": "Missing Clickjacking (X-Frame-Options / frame-ancestors) or MIME-Sniffing Guard",
        "severity": "MEDIUM",
        "cwe": "CWE-1021",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW027",
        "remediation": (
            "Set 'X-Content-Type-Options: nosniff' and 'X-Frame-Options: DENY' (or CSP "
            "frame-ancestors 'none') at the edge WAF/gateway."
        ),
    },
    "WAF-014": {
        "title": "WAF Telemetry Logging Disabled or Sensitive Credential Fields Unredacted",
        "severity": "HIGH",
        "cwe": "CWE-532",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW028",
        "remediation": (
            "Enable WAF logging to SIEM/S3 and explicitly redact Authorization, Cookie, and "
            "X-API-Key headers in WAF logging_configuration.redacted_fields."
        ),
    },
    "WAF-015": {
        "title": "Unsafe HTTP Methods Permitted (TRACE/TRACK/DEBUG) or Paranoia Level Too Low",
        "severity": "MEDIUM",
        "cwe": "CWE-749",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW028",
        "remediation": (
            "Block TRACE, TRACK, and DEBUG methods at the edge and enforce OWASP CRS "
            "paranoia_level >= 1 (level 2 recommended for financial/regulated APIs)."
        ),
    },
}


@dataclasses.dataclass(frozen=True)
class WafFinding:
    """Single deterministic finding produced by the Cloud WAF & JWT Policy Auditor."""

    rule_id: str
    severity: str
    title: str
    resource: str
    message: str
    remediation: str
    cwe: str
    owasp_api: str
    ls141_ref: str
    evidence: Dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def _make_finding(
    rule_id: str,
    resource: str,
    message: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> WafFinding:
    meta = RULE_CATALOG[rule_id]
    return WafFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        resource=resource,
        message=message,
        remediation=meta["remediation"],
        cwe=meta["cwe"],
        owasp_api=meta["owasp_api"],
        ls141_ref=meta["ls141_ref"],
        evidence=evidence or {},
    )


def inspect_jwt_token_header(token: str, allowed_algorithms: Sequence[str]) -> Dict[str, Any]:
    """
    Safely decode and validate a JWT header (unverified structure inspection)
    to detect alg=none, algorithm confusion, and embedded jku/x5u/jwk attacks.
    """
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"valid": False, "errors": ["Malformed JWT: expected 3 dot-separated segments"]}
    header_b64 = parts[0]
    padded = header_b64 + "=" * (-len(header_b64) % 4)
    try:
        header_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return {"valid": False, "errors": [f"Invalid JWT header encoding: {exc}"]}

    errors: List[str] = []
    alg = str(header.get("alg", ""))
    if not alg or alg.lower() == "none":
        errors.append("Forbidden JWT algorithm: 'none' or missing 'alg' claim")
    elif allowed_algorithms and alg not in allowed_algorithms:
        errors.append(f"JWT algorithm '{alg}' is not in pinned allowlist {list(allowed_algorithms)}")

    for dangerous_hdr in ("jku", "x5u", "jwk"):
        if dangerous_hdr in header:
            errors.append(f"Untrusted key-injection header '{dangerous_hdr}' present in JWT header")

    kid = header.get("kid")
    if isinstance(kid, str) and ("../" in kid or ";" in kid or "'" in kid):
        errors.append(f"Suspicious path/SQL injection sequence in JWT 'kid': {kid!r}")

    return {"valid": len(errors) == 0, "header": header, "errors": errors}


def _audit_waf_engine(waf: Dict[str, Any], findings: List[WafFinding]) -> None:
    provider = str(waf.get("provider", "aws_wafv2")).lower()
    mode = str(waf.get("mode", "COUNT")).upper()
    managed_rules = waf.get("managed_rule_groups", [])

    # WAF-001: Engine mode or managed rules in COUNT / DetectionOnly
    count_rules = [
        str(r.get("name", "unnamed"))
        for r in managed_rules
        if str(r.get("override_action", "NONE")).upper() in ("COUNT", "LOG", "DETECTIONONLY")
    ]
    if mode in ("COUNT", "DETECTIONONLY", "LOG", "OFF", "DISABLED") or count_rules:
        findings.append(
            _make_finding(
                "WAF-001",
                f"waf.{provider}.engine",
                f"WAF '{provider}' mode='{mode}' or managed rules in non-blocking mode: {count_rules}.",
                {"mode": mode, "non_blocking_rules": count_rules},
            )
        )

    # WAF-002: Missing OWASP CRS / Core managed rules
    rule_names = {str(r.get("name", "")).lower() for r in managed_rules}
    has_crs = bool(waf.get("owasp_crs_enabled", False)) or any(
        any(key in rn for key in ("commonruleset", "owasp", "crs", "managed_ruleset", "sqli"))
        for rn in rule_names
    )
    anomaly_threshold = waf.get("crs_anomaly_threshold", 5)
    if (not has_crs) or (isinstance(anomaly_threshold, (int, float)) and anomaly_threshold > 10):
        findings.append(
            _make_finding(
                "WAF-002",
                f"waf.{provider}.managed_rules",
                f"OWASP CRS / Core Managed Ruleset missing or anomaly threshold too lax ({anomaly_threshold}).",
                {"has_crs": has_crs, "crs_anomaly_threshold": anomaly_threshold},
            )
        )

    # WAF-003: Oversize handling CONTINUE/NO_MATCH
    oversize_body = str(waf.get("oversize_body_handling", "CONTINUE")).upper()
    oversize_hdr = str(waf.get("oversize_header_handling", "MATCH")).upper()
    if oversize_body != "MATCH" or oversize_hdr != "MATCH":
        findings.append(
            _make_finding(
                "WAF-003",
                f"waf.{provider}.oversize_handling",
                f"Oversize handling permits inspection bypass (body={oversize_body}, header={oversize_hdr}).",
                {"oversize_body_handling": oversize_body, "oversize_header_handling": oversize_hdr},
            )
        )

    # WAF-004: Body/JSON/XML inspection disabled
    body_inspect = bool(waf.get("inspect_request_body", False))
    json_inspect = bool(waf.get("inspect_json_body", False))
    if not body_inspect or not json_inspect:
        findings.append(
            _make_finding(
                "WAF-004",
                f"waf.{provider}.body_inspection",
                f"API payload inspection incomplete (inspect_request_body={body_inspect}, inspect_json_body={json_inspect}).",
                {"inspect_request_body": body_inspect, "inspect_json_body": json_inspect},
            )
        )

    # WAF-005: Edge rate-based DDoS rule
    rate_rule = waf.get("rate_based_rule") or {}
    rb_enabled = bool(rate_rule.get("enabled", False))
    rb_limit = int(rate_rule.get("limit_per_5min", 0))
    if (not rb_enabled) or rb_limit <= 0 or rb_limit > 10000:
        findings.append(
            _make_finding(
                "WAF-005",
                f"waf.{provider}.rate_based_rule",
                f"Edge rate-based DDoS rule disabled or threshold too high (enabled={rb_enabled}, limit_per_5min={rb_limit}).",
                {"enabled": rb_enabled, "limit_per_5min": rb_limit},
            )
        )

    # WAF-006: Bot mitigation
    bot_defense = waf.get("bot_control") or {}
    if not bool(bot_defense.get("enabled", False)):
        findings.append(
            _make_finding(
                "WAF-006",
                f"waf.{provider}.bot_control",
                "Automated bot defense / credential-stuffing protection is not enabled.",
                {"bot_control": bot_defense},
            )
        )

    # WAF-007: Broad IP allowlist or bypass header
    allow_cidrs = [str(c) for c in waf.get("bypass_ip_cidrs", [])]
    bypass_headers = [str(h) for h in waf.get("bypass_headers", [])]
    broad_cidrs = [
        c for c in allow_cidrs if c in ("0.0.0.0/0", "::/0") or re.search(r"/(?:[0-8])$", c)
    ]
    if broad_cidrs or bypass_headers:
        findings.append(
            _make_finding(
                "WAF-007",
                f"waf.{provider}.bypass_rules",
                f"Unsafe WAF bypass detected: broad_cidrs={broad_cidrs}, bypass_headers={bypass_headers}.",
                {"broad_cidrs": broad_cidrs, "bypass_headers": bypass_headers},
            )
        )

    # WAF-014: WAF logging & PII redaction
    logging_cfg = waf.get("logging") or {}
    log_enabled = bool(logging_cfg.get("enabled", False))
    redacted = {str(f).lower() for f in logging_cfg.get("redacted_fields", [])}
    missing_redactions = sorted(REQUIRED_REDACTED_FIELDS - redacted)
    if (not log_enabled) or missing_redactions:
        findings.append(
            _make_finding(
                "WAF-014",
                f"waf.{provider}.logging",
                f"WAF logging disabled ({log_enabled}) or missing credential redaction for {missing_redactions}.",
                {"enabled": log_enabled, "missing_redactions": missing_redactions},
            )
        )

    # WAF-015: Unsafe HTTP methods & paranoia level
    allowed_methods = {str(m).upper() for m in waf.get("allowed_http_methods", ["GET", "POST"])}
    bad_methods = sorted(allowed_methods & FORBIDDEN_HTTP_METHODS)
    paranoia = int(waf.get("paranoia_level", 0))
    if bad_methods or paranoia < 1:
        findings.append(
            _make_finding(
                "WAF-015",
                f"waf.{provider}.methods_paranoia",
                f"Unsafe HTTP methods {bad_methods} permitted or CRS paranoia_level ({paranoia}) < 1.",
                {"forbidden_methods_allowed": bad_methods, "paranoia_level": paranoia},
            )
        )


def _audit_jwt_policy(jwt_cfg: Dict[str, Any], findings: List[WafFinding]) -> None:
    if not jwt_cfg:
        # Missing JWT config triggers WAF-008 & WAF-009
        findings.append(
            _make_finding(
                "WAF-008",
                "jwt.policy",
                "No JWT algorithm allowlist policy defined for API authentication.",
                {"allowed_algorithms": []},
            )
        )
        findings.append(
            _make_finding(
                "WAF-009",
                "jwt.verification",
                "JWT signature and claim validation policy is missing.",
                {"verify_signature": False},
            )
        )
        return

    # WAF-008: alg=none, empty allowlist, or symmetric+asymmetric confusion
    algs = [str(a) for a in jwt_cfg.get("allowed_algorithms", [])]
    algs_lower = {a.lower() for a in algs}
    has_none = "none" in algs_lower
    has_sym = any(a in SYMMETRIC_ALGS for a in algs)
    has_asym = any(a in SAFE_ASYMMETRIC_ALGS for a in algs)
    if (not algs) or has_none or (has_sym and has_asym):
        findings.append(
            _make_finding(
                "WAF-008",
                "jwt.allowed_algorithms",
                f"Unsafe JWT allowed_algorithms={algs} (none={has_none}, mixed_sym_asym={has_sym and has_asym}).",
                {"allowed_algorithms": algs},
            )
        )

    # WAF-009: Signature verification and mandatory claims
    verify_sig = bool(jwt_cfg.get("verify_signature", False))
    require_exp = bool(jwt_cfg.get("require_exp", False))
    issuer = str(jwt_cfg.get("issuer", "")).strip()
    audience = str(jwt_cfg.get("audience", "")).strip()
    clock_skew = int(jwt_cfg.get("clock_skew_seconds", 0))
    if (not verify_sig) or (not require_exp) or (not issuer) or (not audience) or clock_skew > 120:
        findings.append(
            _make_finding(
                "WAF-009",
                "jwt.claims_verification",
                (
                    f"Incomplete JWT validation: verify_signature={verify_sig}, require_exp={require_exp}, "
                    f"issuer={issuer!r}, audience={audience!r}, clock_skew={clock_skew}s."
                ),
                {
                    "verify_signature": verify_sig,
                    "require_exp": require_exp,
                    "issuer": issuer,
                    "audience": audience,
                    "clock_skew_seconds": clock_skew,
                },
            )
        )

    # WAF-010: JWKS transport & header parameter injection
    jwks_uri = str(jwt_cfg.get("jwks_uri", "")).strip()
    cache_ttl = int(jwt_cfg.get("jwks_cache_ttl_seconds", 0))
    allow_jku = bool(jwt_cfg.get("allow_jku_header", False))
    allow_embedded_jwk = bool(jwt_cfg.get("allow_embedded_jwk", False))
    if (
        (not jwks_uri.startswith("https://"))
        or cache_ttl < 60
        or cache_ttl > 86400
        or allow_jku
        or allow_embedded_jwk
    ):
        findings.append(
            _make_finding(
                "WAF-010",
                "jwt.jwks",
                (
                    f"Insecure JWKS handling: jwks_uri={jwks_uri!r}, cache_ttl={cache_ttl}s, "
                    f"allow_jku={allow_jku}, allow_embedded_jwk={allow_embedded_jwk}."
                ),
                {
                    "jwks_uri": jwks_uri,
                    "jwks_cache_ttl_seconds": cache_ttl,
                    "allow_jku_header": allow_jku,
                    "allow_embedded_jwk": allow_embedded_jwk,
                },
            )
        )


def _audit_security_headers(headers_cfg: Dict[str, Any], findings: List[WafFinding]) -> None:
    normalized = {str(k).lower(): str(v) for k, v in headers_cfg.items()}

    # WAF-011: HSTS
    hsts = normalized.get("strict-transport-security", "")
    max_age_match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
    max_age = int(max_age_match.group(1)) if max_age_match else 0
    has_subdomains = "includesubdomains" in hsts.lower()
    if max_age < 31536000 or not has_subdomains:
        findings.append(
            _make_finding(
                "WAF-011",
                "headers.strict-transport-security",
                f"HSTS header missing or weak ({hsts!r}); require max-age>=31536000 and includeSubDomains.",
                {"hsts": hsts, "max_age": max_age, "includeSubDomains": has_subdomains},
            )
        )

    # WAF-012: CSP
    csp = normalized.get("content-security-policy", "")
    csp_lower = csp.lower()
    unsafe_csp = (
        (not csp.strip())
        or ("unsafe-inline" in csp_lower)
        or ("unsafe-eval" in csp_lower)
        or bool(re.search(r"(?:default-src|script-src)[^;]*\*", csp_lower))
    )
    if unsafe_csp:
        findings.append(
            _make_finding(
                "WAF-012",
                "headers.content-security-policy",
                f"Content-Security-Policy missing or contains unsafe directives ({csp!r}).",
                {"csp": csp},
            )
        )

    # WAF-013: X-Content-Type-Options & Clickjacking protection
    xcto = normalized.get("x-content-type-options", "").strip().lower()
    xfo = normalized.get("x-frame-options", "").strip().upper()
    has_frame_ancestors = "frame-ancestors" in csp_lower
    if xcto != "nosniff" or (xfo not in ("DENY", "SAMEORIGIN") and not has_frame_ancestors):
        findings.append(
            _make_finding(
                "WAF-013",
                "headers.clickjacking_mime",
                (
                    f"Missing nosniff or clickjacking guard (X-Content-Type-Options={xcto!r}, "
                    f"X-Frame-Options={xfo!r}, csp_frame_ancestors={has_frame_ancestors})."
                ),
                {
                    "x-content-type-options": xcto,
                    "x-frame-options": xfo,
                    "has_frame_ancestors": has_frame_ancestors,
                },
            )
        )


def audit_waf_jwt_policy(config: Dict[str, Any]) -> List[WafFinding]:
    """Run all 15 Cloud WAF, JWT/JWKS, and Browser Header checks (WAF-001..WAF-015)."""
    findings: List[WafFinding] = []
    _audit_waf_engine(config.get("waf", {}), findings)
    _audit_jwt_policy(config.get("jwt", {}), findings)
    _audit_security_headers(config.get("response_headers", {}), findings)
    return findings


def should_fail(findings: Sequence[WafFinding], fail_on: str) -> bool:
    threshold = SEVERITY_ORDER.get(fail_on.upper(), SEVERITY_ORDER["HIGH"])
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)


def build_hardened_reference_waf_config() -> Dict[str, Any]:
    """Return a compliant zero-finding reference WAF + JWT + Header policy."""
    return {
        "waf": {
            "provider": "aws_wafv2",
            "mode": "BLOCK",
            "owasp_crs_enabled": True,
            "crs_anomaly_threshold": 5,
            "paranoia_level": 2,
            "managed_rule_groups": [
                {"name": "AWSManagedRulesCommonRuleSet", "override_action": "NONE"},
                {"name": "AWSManagedRulesSQLiRuleSet", "override_action": "NONE"},
                {"name": "AWSManagedRulesKnownBadInputsRuleSet", "override_action": "NONE"},
            ],
            "oversize_body_handling": "MATCH",
            "oversize_header_handling": "MATCH",
            "inspect_request_body": True,
            "inspect_json_body": True,
            "rate_based_rule": {
                "enabled": True,
                "limit_per_5min": 2000,
                "aggregate_key_type": "IP",
            },
            "bot_control": {
                "enabled": True,
                "inspection_level": "TARGETED",
            },
            "bypass_ip_cidrs": [],
            "bypass_headers": [],
            "allowed_http_methods": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            "logging": {
                "enabled": True,
                "destination": "arn:aws:firehose:us-east-1:123456789012:deliverystream/aws-waf-logs-prod",
                "redacted_fields": ["authorization", "cookie", "x-api-key"],
            },
        },
        "jwt": {
            "allowed_algorithms": ["ES256", "RS256"],
            "verify_signature": True,
            "require_exp": True,
            "issuer": "https://auth.laabe.example/",
            "audience": "https://api.laabe.example",
            "clock_skew_seconds": 30,
            "jwks_uri": "https://auth.laabe.example/.well-known/jwks.json",
            "jwks_cache_ttl_seconds": 600,
            "allow_jku_header": False,
            "allow_embedded_jwk": False,
        },
        "response_headers": {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cloud WAF, JWT/JWKS & Security Header Auditor (WAF-001..WAF-015)"
    )
    parser.add_argument("--config", type=Path, required=True, help="Path to WAF/JWT policy JSON.")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Exit 2 when any finding >= severity (default: HIGH).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    findings = audit_waf_jwt_policy(cfg)

    if args.json:
        payload = {
            "auditor": "cloud_waf_jwt_policy_auditor",
            "rules_evaluated": len(RULE_CATALOG),
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"[WAF Auditor] Evaluated {len(RULE_CATALOG)} rules -> {len(findings)} finding(s).")
        for f in findings:
            print(f"  - [{f.severity}] {f.rule_id} ({f.resource}): {f.message}")

    return 2 if should_fail(findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
