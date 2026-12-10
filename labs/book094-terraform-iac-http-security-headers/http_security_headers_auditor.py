#!/usr/bin/env python3
"""Zero-Dependency HTTP & CSP Security Headers Defense-in-Depth Auditor.

Provides pure Python 3.11+ parsing and auditing for raw HTTP response headers
and JSON header maps, including a full CSP Level 3 directive AST analyzer,
HSTS preload eligibility checker, Cross-Origin Isolation (COOP/COEP/CORP),
CORS misconfiguration analysis, Set-Cookie / __Host- / __Secure- prefix
enforcement, hardened baseline template generation (strict-spa, api,
static-docs), deterministic 0-100 scoring (A+ through F), and JSON /
Markdown / SARIF 2.1.0 output.

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 -B http_security_headers_auditor.py <headers_file> [options]
    PYTHONDONTWRITEBYTECODE=1 python3 -B http_security_headers_auditor.py --generate-baseline strict-spa

Exit codes:
    0 - Policy check passed (no findings >= --fail-on threshold and score >= --min-score)
    1 - Policy violation detected
    2 - Input parse error or I/O error
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from enum import Enum
import json
from pathlib import Path
import re
import sys
from typing import Any

TOOL_NAME = "HeaderShield-ZeroDep"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

HSTS_MIN_MAX_AGE = 31_536_000  # 1 year in seconds


class Severity(str, Enum):
    """Normalized severity levels for HTTP security header findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}

SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
}

SEVERITY_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

SEVERITY_CVSS_HINT: dict[Severity, str] = {
    Severity.CRITICAL: "9.0",
    Severity.HIGH: "7.4",
    Severity.MEDIUM: "5.3",
    Severity.LOW: "2.8",
}


class HeaderParseError(Exception):
    """Raised when raw HTTP header text or JSON header map cannot be parsed."""


@dataclass(frozen=True)
class HeaderRule:
    """Metadata describing a single HTTP security header audit rule."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str


@dataclass
class HeaderFinding:
    """Concrete security finding produced by the HTTP header auditor."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    header: str
    message: str
    remediation: str
    line: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "header": self.header,
            "message": self.message,
            "remediation": self.remediation,
            "line": self.line,
        }


@dataclass
class CspDirective:
    """Single parsed CSP Level 3 directive."""

    name: str
    sources: list[str]
    raw: str


@dataclass
class CspPolicy:
    """Structured AST of a Content-Security-Policy header."""

    raw: str
    directives: dict[str, CspDirective] = field(default_factory=dict)
    duplicate_directives: list[str] = field(default_factory=list)

    def effective_sources(self, directive_name: str) -> list[str] | None:
        """Resolve effective source list with W3C CSP3 fallback to default-src."""
        name = directive_name.lower()
        if name in self.directives:
            return self.directives[name].sources
        if name in ("script-src-elem", "script-src-attr") and "script-src" in self.directives:
            return self.directives["script-src"].sources
        if name in ("style-src-elem", "style-src-attr") and "style-src" in self.directives:
            return self.directives["style-src"].sources
        fallback_eligible = {
            "script-src",
            "script-src-elem",
            "style-src",
            "object-src",
            "img-src",
            "connect-src",
            "font-src",
            "frame-src",
            "media-src",
            "worker-src",
        }
        if name in fallback_eligible and "default-src" in self.directives:
            return self.directives["default-src"].sources
        return None


@dataclass
class HstsPolicy:
    """Parsed representation of a Strict-Transport-Security header."""

    raw: str
    max_age: int | None = None
    include_subdomains: bool = False
    preload: bool = False
    unknown_directives: list[str] = field(default_factory=list)

    @property
    def preload_eligible(self) -> bool:
        return (
            self.max_age is not None
            and self.max_age >= HSTS_MIN_MAX_AGE
            and self.include_subdomains
            and self.preload
        )


@dataclass
class ParsedCookie:
    """Parsed attributes of a single Set-Cookie response header."""

    name: str
    value_present: bool
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None
    path: str | None = None
    domain: str | None = None
    max_age: int | None = None
    expires: str | None = None
    raw: str = ""


@dataclass
class HeaderAuditReport:
    """Deterministic audit report for an HTTP response header set."""

    target: str
    profile: str
    headers_count: int
    score: int
    grade: str
    passed: bool
    fail_on: Severity
    min_score: int
    severity_counts: dict[str, int]
    findings: list[HeaderFinding]
    csp_summary: dict[str, Any]
    hsts_summary: dict[str, Any]
    cross_origin_isolated: bool
    cookies_inspected: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "target": self.target,
            "profile": self.profile,
            "headers_count": self.headers_count,
            "score": self.score,
            "grade": self.grade,
            "passed": self.passed,
            "fail_on": self.fail_on.value,
            "min_score": self.min_score,
            "severity_counts": self.severity_counts,
            "findings_count": len(self.findings),
            "cross_origin_isolated": self.cross_origin_isolated,
            "cookies_inspected": self.cookies_inspected,
            "csp_summary": self.csp_summary,
            "hsts_summary": self.hsts_summary,
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Rule Catalog (HDR-001 through HDR-029)
# ---------------------------------------------------------------------------

HEADER_RULES: dict[str, HeaderRule] = {
    "HDR-001": HeaderRule(
        rule_id="HDR-001",
        title="Missing Content-Security-Policy Header",
        severity=Severity.HIGH,
        category="Content Security Policy",
        description="Response does not send a Content-Security-Policy header to constrain script, object, and framing origins.",
        remediation="Add a strict CSP header, e.g. `default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.",
    ),
    "HDR-002": HeaderRule(
        rule_id="HDR-002",
        title="Duplicate Directive in Content-Security-Policy",
        severity=Severity.LOW,
        category="Content Security Policy",
        description="CSP contains duplicate directive names; per W3C CSP3, browsers silently ignore subsequent duplicates.",
        remediation="Consolidate all allowed sources into a single directive occurrence.",
    ),
    "HDR-003": HeaderRule(
        rule_id="HDR-003",
        title="CSP Allows 'unsafe-inline' Script Execution",
        severity=Severity.HIGH,
        category="Content Security Policy",
        description="Effective `script-src` allows `'unsafe-inline'` without nonce/hash or `'strict-dynamic'` gating.",
        remediation="Remove `'unsafe-inline'` and migrate inline scripts to per-response cryptographic nonces (`'nonce-...'`) or SHA-256 hashes.",
    ),
    "HDR-004": HeaderRule(
        rule_id="HDR-004",
        title="CSP Allows 'unsafe-eval' Dynamic Code Execution",
        severity=Severity.HIGH,
        category="Content Security Policy",
        description="Effective `script-src` includes `'unsafe-eval'`, permitting dynamic evaluation of strings as JavaScript.",
        remediation="Remove `'unsafe-eval'` and precompile templates or JSON parsing without runtime code generation.",
    ),
    "HDR-005": HeaderRule(
        rule_id="HDR-005",
        title="CSP Permits Overly Broad Script Source (*, http:, or data:)",
        severity=Severity.HIGH,
        category="Content Security Policy",
        description="Effective `script-src` allows wildcard `*`, plaintext `http:`, or `data:` script URIs.",
        remediation="Replace wildcards and unsafe schemes with `'self'`, explicit HTTPS origins, or `'strict-dynamic'` with nonces.",
    ),
    "HDR-006": HeaderRule(
        rule_id="HDR-006",
        title="CSP Missing object-src 'none' Restriction",
        severity=Severity.MEDIUM,
        category="Content Security Policy",
        description="CSP does not block legacy plugin/object execution via `object-src 'none'` (or `default-src 'none'`).",
        remediation="Add `object-src 'none'` to the Content-Security-Policy header.",
    ),
    "HDR-007": HeaderRule(
        rule_id="HDR-007",
        title="CSP Missing base-uri Restriction",
        severity=Severity.MEDIUM,
        category="Content Security Policy",
        description="CSP does not restrict `<base>` URL rewriting via `base-uri 'none'` or `base-uri 'self'`.",
        remediation="Add `base-uri 'none'` (preferred) or `base-uri 'self'` to prevent relative script URL hijacking.",
    ),
    "HDR-008": HeaderRule(
        rule_id="HDR-008",
        title="Missing Clickjacking Protection (frame-ancestors)",
        severity=Severity.MEDIUM,
        category="Content Security Policy",
        description="CSP omits `frame-ancestors`, leaving framing defense unconfigured or reliant only on legacy headers.",
        remediation="Add `frame-ancestors 'none'` (or explicit trusted origins) to Content-Security-Policy.",
    ),
    "HDR-009": HeaderRule(
        rule_id="HDR-009",
        title="CSP 'strict-dynamic' Declared Without Nonce or Hash",
        severity=Severity.HIGH,
        category="Content Security Policy",
        description="`'strict-dynamic'` ignores host allowlists and requires at least one cryptographic `'nonce-...'` or hash source.",
        remediation="Pair `'strict-dynamic'` with a per-request `'nonce-<base64>'` or `'sha256-...'` hash in `script-src`.",
    ),
    "HDR-010": HeaderRule(
        rule_id="HDR-010",
        title="CSP Nonce or Hash Token Weak or Malformed",
        severity=Severity.MEDIUM,
        category="Content Security Policy",
        description="A CSP `'nonce-...'` or hash token fails minimum entropy (128-bit / >= 16 base64 chars) or syntax validation.",
        remediation="Generate at least 128 bits (16 random bytes -> >= 22 base64 characters) of cryptographic entropy per HTTP response.",
    ),
    "HDR-011": HeaderRule(
        rule_id="HDR-011",
        title="CSP Missing form-action or upgrade-insecure-requests Hardening",
        severity=Severity.LOW,
        category="Content Security Policy",
        description="HTML document CSP omits `form-action` constraint or `upgrade-insecure-requests` directive.",
        remediation="Include `form-action 'self'` and `upgrade-insecure-requests` for HTML web applications.",
    ),
    "HDR-012": HeaderRule(
        rule_id="HDR-012",
        title="Missing Strict-Transport-Security (HSTS) Header",
        severity=Severity.HIGH,
        category="Transport Security",
        description="Response omits `Strict-Transport-Security`, allowing protocol downgrade on initial HTTP visits.",
        remediation="Send `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` over HTTPS.",
    ),
    "HDR-013": HeaderRule(
        rule_id="HDR-013",
        title="HSTS max-age Below Minimum 1-Year Requirement",
        severity=Severity.MEDIUM,
        category="Transport Security",
        description="HSTS `max-age` is missing, malformed, or shorter than 31536000 seconds (1 year).",
        remediation="Increase `max-age` to at least `31536000` (recommended `63072000` for two-year preload alignment).",
    ),
    "HDR-014": HeaderRule(
        rule_id="HDR-014",
        title="HSTS Not Eligible for Browser Preload List",
        severity=Severity.LOW,
        category="Transport Security",
        description="HSTS header lacks `includeSubDomains` or `preload` required for Chromium/Firefox preload inclusion.",
        remediation="Verify subdomain TLS readiness and add `includeSubDomains; preload`.",
    ),
    "HDR-015": HeaderRule(
        rule_id="HDR-015",
        title="Missing or Invalid X-Content-Type-Options Header",
        severity=Severity.MEDIUM,
        category="Browser Hardening",
        description="Response lacks `X-Content-Type-Options: nosniff`, allowing MIME-type sniffing by browsers.",
        remediation="Always emit `X-Content-Type-Options: nosniff` on every HTTP response.",
    ),
    "HDR-016": HeaderRule(
        rule_id="HDR-016",
        title="Missing or Unsafe Referrer-Policy Header",
        severity=Severity.MEDIUM,
        category="Privacy & Leakage",
        description="Referrer-Policy is absent or set to an unsafe value (`unsafe-url`, `no-referrer-when-downgrade`).",
        remediation="Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
    ),
    "HDR-017": HeaderRule(
        rule_id="HDR-017",
        title="Missing Permissions-Policy Header",
        severity=Severity.LOW,
        category="Browser Hardening",
        description="Response does not restrict powerful browser features (camera, microphone, geolocation, payment) via Permissions-Policy.",
        remediation="Add `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`.",
    ),
    "HDR-018": HeaderRule(
        rule_id="HDR-018",
        title="Incomplete Cross-Origin Isolation Headers (COOP/COEP/CORP)",
        severity=Severity.LOW,
        category="Cross-Origin Isolation",
        description="Response is missing one or more Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy, or Cross-Origin-Resource-Policy headers.",
        remediation="Set `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp` (or `credentialless`), and `Cross-Origin-Resource-Policy: same-origin`.",
    ),
    "HDR-019": HeaderRule(
        rule_id="HDR-019",
        title="Deprecated X-XSS-Protection Header Enabled",
        severity=Severity.LOW,
        category="Deprecated Headers",
        description="`X-XSS-Protection: 1` is deprecated across modern browsers and can introduce client-side XS-Leaks.",
        remediation="Remove `X-XSS-Protection` or explicitly set `X-XSS-Protection: 0` while enforcing strict CSP.",
    ),
    "HDR-020": HeaderRule(
        rule_id="HDR-020",
        title="Server or Runtime Version Disclosure Header Present",
        severity=Severity.LOW,
        category="Information Disclosure",
        description="Response exposes server/framework technology details via `Server`, `X-Powered-By`, or `X-AspNet-Version`.",
        remediation="Strip `X-Powered-By` and `X-AspNet-Version`, and suppress version banners in `Server`.",
    ),
    "HDR-021": HeaderRule(
        rule_id="HDR-021",
        title="CORS Wildcard Origin Combined With Allow-Credentials",
        severity=Severity.CRITICAL,
        category="CORS Security",
        description="Response sets `Access-Control-Allow-Origin: *` alongside `Access-Control-Allow-Credentials: true`.",
        remediation="Never combine `*` with credentials; validate origins against an explicit allowlist.",
    ),
    "HDR-022": HeaderRule(
        rule_id="HDR-022",
        title="CORS Trusts Dangerous 'null' Origin",
        severity=Severity.HIGH,
        category="CORS Security",
        description="`Access-Control-Allow-Origin: null` permits sandboxed iframes and local contexts to read cross-origin responses.",
        remediation="Reject `null` origins and only emit explicit trusted HTTPS origins.",
    ),
    "HDR-023": HeaderRule(
        rule_id="HDR-023",
        title="CORS Reflects Untrusted Request Origin",
        severity=Severity.CRITICAL,
        category="CORS Security",
        description="Server reflected the supplied untrusted probe `Origin` header directly in `Access-Control-Allow-Origin`.",
        remediation="Compare incoming `Origin` against an exact allowlist before reflecting it.",
    ),
    "HDR-024": HeaderRule(
        rule_id="HDR-024",
        title="CORS Origin-Specific Response Missing 'Vary: Origin'",
        severity=Severity.MEDIUM,
        category="CORS Security",
        description="Response sets a specific `Access-Control-Allow-Origin` origin without `Vary: Origin`, risking shared cache poisoning.",
        remediation="Include `Origin` in the `Vary` response header whenever ACAO varies per caller.",
    ),
    "HDR-025": HeaderRule(
        rule_id="HDR-025",
        title="Set-Cookie Missing Secure Attribute",
        severity=Severity.HIGH,
        category="Cookie Security",
        description="Cookie lacks the `Secure` attribute and may be transmitted over unencrypted HTTP.",
        remediation="Add the `Secure` flag to every cookie served by HTTPS applications.",
    ),
    "HDR-026": HeaderRule(
        rule_id="HDR-026",
        title="Set-Cookie Missing HttpOnly Attribute",
        severity=Severity.MEDIUM,
        category="Cookie Security",
        description="Cookie lacks `HttpOnly`, exposing its value to client-side `document.cookie` scripts.",
        remediation="Add `HttpOnly` to session, authentication, and state cookies.",
    ),
    "HDR-027": HeaderRule(
        rule_id="HDR-027",
        title="Set-Cookie Missing or Invalid SameSite Attribute",
        severity=Severity.HIGH,
        category="Cookie Security",
        description="Cookie either omits `SameSite` or sets `SameSite=None` without the mandatory `Secure` attribute.",
        remediation="Set `SameSite=Lax` or `SameSite=Strict` (or `SameSite=None; Secure` only when cross-site cookies are strictly required).",
    ),
    "HDR-028": HeaderRule(
        rule_id="HDR-028",
        title="Set-Cookie Violates __Host- or __Secure- Prefix Contract",
        severity=Severity.HIGH,
        category="Cookie Security",
        description="Cookie using `__Host-` or `__Secure-` prefix violates RFC 6265bis binding requirements.",
        remediation="For `__Host-`, require `Secure`, `Path=/`, and omit `Domain`. For `__Secure-`, require `Secure`.",
    ),
    "HDR-029": HeaderRule(
        rule_id="HDR-029",
        title="Duplicate Single-Value Security Header Detected",
        severity=Severity.MEDIUM,
        category="Header Hygiene",
        description="Multiple conflicting occurrences of a single-value security header were emitted on the same response.",
        remediation="Deduplicate header injection across reverse proxy, CDN, and application middleware layers.",
    ),
}


# ---------------------------------------------------------------------------
# HTTP Header Ingestion & Normalization
# ---------------------------------------------------------------------------

_SINGLE_VALUE_HEADERS = {
    "strict-transport-security",
    "x-content-type-options",
    "referrer-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
    "x-frame-options",
}


def parse_raw_http_headers(raw_text: str) -> tuple[dict[str, list[str]], dict[str, int]]:
    """Parse raw HTTP response header text into lowercase multi-value map and first-seen lines."""
    normalized_text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    headers: dict[str, list[str]] = {}
    line_map: dict[str, int] = {}
    lines = normalized_text.split("\n")

    started = False
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            if started:
                break  # Blank line ends the HTTP header block
            continue
        if not started and re.match(r"^HTTP/\d(?:\.\d)?\s+\d{3}\b", stripped, re.IGNORECASE):
            started = True
            continue
        if ":" not in line:
            raise HeaderParseError(f"Line {idx}: malformed HTTP header (missing ':'): {line!r}")
        name, value = line.split(":", 1)
        key = name.strip().lower()
        if not key or not re.match(r"^[!#$%&'*+\-.^_`|~0-9a-z]+$", key):
            raise HeaderParseError(f"Line {idx}: invalid HTTP header name: {name!r}")
        started = True
        headers.setdefault(key, []).append(value.strip())
        line_map.setdefault(key, idx)

    return headers, line_map


def normalize_headers_input(
    data: str | dict[str, Any] | list[tuple[str, str]],
) -> tuple[dict[str, list[str]], dict[str, int]]:
    """Accept raw HTTP text, JSON text, dict, or header tuple list."""
    if isinstance(data, str):
        trimmed = data.strip()
        if trimmed.startswith("{"):
            try:
                parsed = json.loads(trimmed)
            except json.JSONDecodeError as exc:
                raise HeaderParseError(f"Invalid JSON header payload: {exc}") from exc
            if not isinstance(parsed, dict):
                raise HeaderParseError("JSON header input must be an object mapping header names to values.")
            return normalize_headers_input(parsed)
        return parse_raw_http_headers(data)

    headers: dict[str, list[str]] = {}
    line_map: dict[str, int] = {}
    if isinstance(data, dict):
        for idx, (k, v) in enumerate(data.items(), start=1):
            key = str(k).strip().lower()
            if not key:
                continue
            if isinstance(v, list):
                vals = [str(item).strip() for item in v]
            else:
                vals = [str(v).strip()]
            headers.setdefault(key, []).extend(vals)
            line_map.setdefault(key, idx)
        return headers, line_map

    if isinstance(data, list):
        for idx, pair in enumerate(data, start=1):
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise HeaderParseError(f"Header tuple #{idx} must contain exactly (name, value).")
            key = str(pair[0]).strip().lower()
            headers.setdefault(key, []).append(str(pair[1]).strip())
            line_map.setdefault(key, idx)
        return headers, line_map

    raise HeaderParseError(f"Unsupported headers input type: {type(data).__name__}")


# ---------------------------------------------------------------------------
# CSP Level 3, HSTS, and Set-Cookie Parsers
# ---------------------------------------------------------------------------

_NONCE_RE = re.compile(r"^'nonce-([A-Za-z0-9+/=_\-]+)'$", re.IGNORECASE)
_HASH_RE = re.compile(r"^'(sha256|sha384|sha512)-([A-Za-z0-9+/=_\-]+)'$", re.IGNORECASE)


def parse_csp_policy(raw_csp: str) -> CspPolicy:
    """Parse a CSP Level 3 policy string into structured directives."""
    policy = CspPolicy(raw=raw_csp.strip())
    if not policy.raw:
        return policy

    for segment in policy.raw.split(";"):
        cleaned = segment.strip()
        if not cleaned:
            continue
        parts = cleaned.split()
        name = parts[0].lower()
        sources = parts[1:]
        if name in policy.directives:
            policy.duplicate_directives.append(name)
            continue
        policy.directives[name] = CspDirective(name=name, sources=sources, raw=cleaned)
    return policy


def parse_hsts_header(raw_hsts: str) -> HstsPolicy:
    """Parse a Strict-Transport-Security header into an `HstsPolicy`."""
    policy = HstsPolicy(raw=raw_hsts.strip())
    for part in policy.raw.split(";"):
        token = part.strip()
        if not token:
            continue
        if "=" in token:
            k, v = token.split("=", 1)
            key = k.strip().lower()
            val = v.strip().strip('"')
            if key == "max-age":
                if val.isdigit():
                    policy.max_age = int(val)
                else:
                    policy.max_age = -1
            else:
                policy.unknown_directives.append(token)
        else:
            low = token.lower()
            if low == "includesubdomains":
                policy.include_subdomains = True
            elif low == "preload":
                policy.preload = True
            else:
                policy.unknown_directives.append(token)
    return policy


def parse_set_cookie(raw_cookie: str) -> ParsedCookie:
    """Parse a single `Set-Cookie` header value into structured attributes."""
    parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
    if not parts:
        return ParsedCookie(name="", value_present=False, raw=raw_cookie)

    first = parts[0]
    if "=" in first:
        c_name, c_val = first.split("=", 1)
    else:
        c_name, c_val = first, ""

    cookie = ParsedCookie(
        name=c_name.strip(),
        value_present=bool(c_val.strip()),
        raw=raw_cookie.strip(),
    )

    for attr in parts[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            key = k.strip().lower()
            val = v.strip()
            if key == "samesite":
                cookie.same_site = val
            elif key == "path":
                cookie.path = val
            elif key == "domain":
                cookie.domain = val
            elif key == "max-age":
                try:
                    cookie.max_age = int(val)
                except ValueError:
                    pass
            elif key == "expires":
                cookie.expires = val
        else:
            low = attr.lower()
            if low == "secure":
                cookie.secure = True
            elif low == "httponly":
                cookie.http_only = True

    return cookie


# ---------------------------------------------------------------------------
# Hardened Baseline Generator
# ---------------------------------------------------------------------------


def generate_baseline_headers(
    profile: str = "strict-spa",
    nonce_placeholder: str = "REPLACE_WITH_128BIT_PER_REQUEST_NONCE",
) -> dict[str, str]:
    """Generate a Grade A+ defense-in-depth HTTP security header baseline."""
    key = profile.strip().lower()
    common = {
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
        "X-Frame-Options": "DENY",
    }

    if key == "strict-spa":
        return {
            **common,
            "Content-Security-Policy": (
                f"default-src 'none'; "
                f"script-src 'nonce-{nonce_placeholder}' 'strict-dynamic'; "
                f"style-src 'self'; "
                f"img-src 'self' data:; "
                f"font-src 'self'; "
                f"connect-src 'self'; "
                f"object-src 'none'; "
                f"base-uri 'none'; "
                f"form-action 'self'; "
                f"frame-ancestors 'none'; "
                f"upgrade-insecure-requests"
            ),
        }

    if key == "api":
        return {
            **common,
            "Content-Security-Policy": "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            "Cache-Control": "no-store",
        }

    if key == "static-docs":
        return {
            **common,
            "Content-Security-Policy": (
                "default-src 'none'; "
                "script-src 'self'; "
                "style-src 'self'; "
                "img-src 'self'; "
                "font-src 'self'; "
                "object-src 'none'; "
                "base-uri 'none'; "
                "form-action 'none'; "
                "frame-ancestors 'none'; "
                "upgrade-insecure-requests"
            ),
        }

    raise ValueError(f"Unknown baseline profile {profile!r}. Choose from: strict-spa, api, static-docs.")


# ---------------------------------------------------------------------------
# HTTP Security Headers Auditor Engine
# ---------------------------------------------------------------------------

_UNSAFE_REFERRER_POLICIES = {"unsafe-url", "no-referrer-when-downgrade", ""}
_SAFE_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
_DISCLOSURE_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
_SERVER_VERSION_RE = re.compile(r"/\d+(?:\.\d+)*")


class HttpSecurityHeadersAuditor:
    """Offline defense-in-depth auditor for HTTP security headers, CSP3, HSTS, CORS, and Cookies."""

    def __init__(
        self,
        profile: str = "strict-spa",
        fail_on: Severity = Severity.HIGH,
        min_score: int = 80,
        request_origin: str | None = None,
    ) -> None:
        self.profile = profile.strip().lower()
        self.fail_on = fail_on
        self.min_score = min_score
        self.request_origin = request_origin

    def audit_file(self, path: str | Path) -> HeaderAuditReport:
        p = Path(path)
        try:
            content = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise HeaderParseError(f"Unable to read header file {p}: {exc}") from exc
        return self.audit(content, target=str(p))

    def audit(
        self,
        headers_input: str | dict[str, Any] | list[tuple[str, str]],
        target: str = "<memory>",
    ) -> HeaderAuditReport:
        headers, line_map = normalize_headers_input(headers_input)
        findings: list[HeaderFinding] = []

        # 1. Duplicate single-value header hygiene (HDR-029)
        for h_name in sorted(_SINGLE_VALUE_HEADERS):
            vals = headers.get(h_name, [])
            if len(vals) > 1:
                self._add(
                    findings,
                    "HDR-029",
                    h_name,
                    f"Header `{h_name}` appears {len(vals)} times; duplicate security headers cause unpredictable browser enforcement.",
                    line=line_map.get(h_name, 1),
                )

        # 2. Content-Security-Policy Level 3 deep audit (HDR-001..HDR-011)
        csp_summary = self._audit_csp(headers, line_map, findings)

        # 3. HSTS audit (HDR-012..HDR-014)
        hsts_summary = self._audit_hsts(headers, line_map, findings)

        # 4. Browser Hardening & Cross-Origin Isolation (HDR-015..HDR-020)
        cross_origin_isolated = self._audit_browser_hardening(headers, line_map, findings)

        # 5. CORS configuration audit (HDR-021..HDR-024)
        self._audit_cors(headers, line_map, findings)

        # 6. Set-Cookie & cookie prefix audit (HDR-025..HDR-028)
        cookies_inspected = self._audit_cookies(headers, line_map, findings)

        # Deterministic sort & scoring
        findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.header, f.message))

        counts = {sev.value: 0 for sev in Severity}
        penalty = 0
        for f in findings:
            counts[f.severity.value] += 1
            penalty += SEVERITY_WEIGHT[f.severity]

        score = max(0, 100 - penalty)
        grade = self._compute_grade(score, counts)

        fail_rank = SEVERITY_RANK[self.fail_on]
        has_blocking_finding = any(SEVERITY_RANK[f.severity] >= fail_rank for f in findings)
        passed = (not has_blocking_finding) and (score >= self.min_score)

        return HeaderAuditReport(
            target=target,
            profile=self.profile,
            headers_count=sum(len(v) for v in headers.values()),
            score=score,
            grade=grade,
            passed=passed,
            fail_on=self.fail_on,
            min_score=self.min_score,
            severity_counts=counts,
            findings=findings,
            csp_summary=csp_summary,
            hsts_summary=hsts_summary,
            cross_origin_isolated=cross_origin_isolated,
            cookies_inspected=cookies_inspected,
        )

    def _add(
        self,
        findings: list[HeaderFinding],
        rule_id: str,
        header: str,
        message: str,
        line: int = 1,
        severity_override: Severity | None = None,
    ) -> None:
        rule = HEADER_RULES[rule_id]
        findings.append(
            HeaderFinding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=severity_override or rule.severity,
                category=rule.category,
                header=header,
                message=message,
                remediation=rule.remediation,
                line=line,
            )
        )

    @staticmethod
    def _compute_grade(score: int, counts: dict[str, int]) -> str:
        if counts.get("CRITICAL", 0) > 0:
            return "F"
        total = sum(counts.values())
        if score >= 97 and total == 0:
            return "A+"
        if score >= 90:
            return "A"
        if score >= 80:
            return "B"
        if score >= 70:
            return "C"
        if score >= 60:
            return "D"
        return "F"

    # ---- CSP Level 3 Audit ----

    def _audit_csp(
        self,
        headers: dict[str, list[str]],
        line_map: dict[str, int],
        findings: list[HeaderFinding],
    ) -> dict[str, Any]:
        csp_vals = headers.get("content-security-policy", [])
        if not csp_vals or not any(v.strip() for v in csp_vals):
            self._add(
                findings,
                "HDR-001",
                "content-security-policy",
                "No enforcing `Content-Security-Policy` header found.",
                line=1,
            )
            return {"present": False, "directives": [], "has_strict_dynamic": False, "has_nonce_or_hash": False}

        line = line_map.get("content-security-policy", 1)
        # Analyze each policy header (browsers intersect multiple CSP headers)
        policies = [parse_csp_policy(v) for v in csp_vals if v.strip()]
        primary = policies[0]

        for pol in policies:
            if pol.duplicate_directives:
                self._add(
                    findings,
                    "HDR-002",
                    "content-security-policy",
                    f"Duplicate CSP directive(s) ignored by browsers: {', '.join(sorted(set(pol.duplicate_directives)))}.",
                    line=line,
                )

        # Evaluate effective script-src across primary policy
        script_sources = primary.effective_sources("script-src")
        has_nonce = False
        has_hash = False
        has_strict_dynamic = False

        if script_sources is not None:
            lowered = [s.lower() for s in script_sources]
            has_strict_dynamic = "'strict-dynamic'" in lowered

            for src in script_sources:
                m_nonce = _NONCE_RE.match(src)
                if m_nonce:
                    has_nonce = True
                    token = m_nonce.group(1)
                    if len(token) < 16:
                        self._add(
                            findings,
                            "HDR-010",
                            "content-security-policy",
                            f"CSP nonce `{src}` is shorter than 16 base64 characters (<128 bits entropy).",
                            line=line,
                        )
                m_hash = _HASH_RE.match(src)
                if m_hash:
                    has_hash = True
                    digest = m_hash.group(2)
                    if len(digest) < 32:
                        self._add(
                            findings,
                            "HDR-010",
                            "content-security-policy",
                            f"CSP hash `{src}` appears truncated or malformed.",
                            line=line,
                        )

            # HDR-003: 'unsafe-inline' without nonce/hash or strict-dynamic
            if "'unsafe-inline'" in lowered and not (has_nonce or has_hash or has_strict_dynamic):
                self._add(
                    findings,
                    "HDR-003",
                    "content-security-policy",
                    "Effective `script-src` allows `'unsafe-inline'` without cryptographic nonce or hash gating.",
                    line=line,
                )

            # HDR-004: 'unsafe-eval'
            if "'unsafe-eval'" in lowered:
                self._add(
                    findings,
                    "HDR-004",
                    "content-security-policy",
                    "Effective `script-src` allows `'unsafe-eval'`, weakening script injection defenses.",
                    line=line,
                )

            # HDR-005: wildcard *, http:, data: in script-src (note: strict-dynamic ignores host allowlists in CSP3,
            # but legacy CSP1/2 fallback or misconfiguration still warrants flagging data: or wildcard without strict-dynamic)
            dangerous_tokens = [
                s for s in script_sources
                if s.lower() in ("*", "http:", "https:", "data:")
                and not (has_strict_dynamic and s.lower() == "https:")
            ]
            if dangerous_tokens:
                self._add(
                    findings,
                    "HDR-005",
                    "content-security-policy",
                    f"Effective `script-src` permits overly broad source(s): {', '.join(dangerous_tokens)}.",
                    line=line,
                )

            # HDR-009: 'strict-dynamic' without nonce or hash
            if has_strict_dynamic and not (has_nonce or has_hash):
                self._add(
                    findings,
                    "HDR-009",
                    "content-security-policy",
                    "`script-src` declares `'strict-dynamic'` without a `'nonce-...'` or `'sha256/384/512-...'` source.",
                    line=line,
                )
        else:
            # Neither script-src nor default-src defined
            self._add(
                findings,
                "HDR-005",
                "content-security-policy",
                "CSP defines neither `script-src` nor `default-src`, leaving script origins unrestricted.",
                line=line,
            )

        # HDR-006: object-src 'none'
        obj_sources = primary.effective_sources("object-src")
        if obj_sources is None or [s.lower() for s in obj_sources] != ["'none'"]:
            self._add(
                findings,
                "HDR-006",
                "content-security-policy",
                "CSP does not enforce `object-src 'none'` (or `default-src 'none'`).",
                line=line,
            )

        # HDR-007: base-uri restriction
        base_dir = primary.directives.get("base-uri")
        if base_dir is None or not base_dir.sources or any(s.lower() not in ("'none'", "'self'") for s in base_dir.sources):
            self._add(
                findings,
                "HDR-007",
                "content-security-policy",
                "CSP does not constrain `base-uri` to `'none'` or `'self'`.",
                line=line,
            )

        # HDR-008: frame-ancestors
        if "frame-ancestors" not in primary.directives:
            self._add(
                findings,
                "HDR-008",
                "content-security-policy",
                "CSP omits `frame-ancestors` directive for modern clickjacking protection.",
                line=line,
            )

        # HDR-011: HTML profiles should define form-action and upgrade-insecure-requests
        if self.profile != "api":
            missing_html_dirs = [
                d for d in ("form-action", "upgrade-insecure-requests")
                if d not in primary.directives
            ]
            if missing_html_dirs:
                self._add(
                    findings,
                    "HDR-011",
                    "content-security-policy",
                    f"HTML profile `{self.profile}` CSP omits recommended directive(s): {', '.join(missing_html_dirs)}.",
                    line=line,
                )

        return {
            "present": True,
            "directives": sorted(primary.directives.keys()),
            "duplicate_directives": sorted(set(primary.duplicate_directives)),
            "has_strict_dynamic": has_strict_dynamic,
            "has_nonce_or_hash": has_nonce or has_hash,
        }

    # ---- HSTS Audit ----

    def _audit_hsts(
        self,
        headers: dict[str, list[str]],
        line_map: dict[str, int],
        findings: list[HeaderFinding],
    ) -> dict[str, Any]:
        hsts_vals = headers.get("strict-transport-security", [])
        if not hsts_vals or not hsts_vals[0].strip():
            self._add(
                findings,
                "HDR-012",
                "strict-transport-security",
                "Response omits `Strict-Transport-Security` header.",
                line=1,
            )
            return {"present": False, "max_age": None, "include_subdomains": False, "preload": False, "preload_eligible": False}

        line = line_map.get("strict-transport-security", 1)
        hsts = parse_hsts_header(hsts_vals[0])

        if hsts.max_age is None or hsts.max_age < HSTS_MIN_MAX_AGE:
            self._add(
                findings,
                "HDR-013",
                "strict-transport-security",
                f"HSTS `max-age` is `{hsts.max_age}` (minimum recommended is {HSTS_MIN_MAX_AGE} seconds / 1 year).",
                line=line,
            )

        if not hsts.include_subdomains or not hsts.preload:
            missing = []
            if not hsts.include_subdomains:
                missing.append("includeSubDomains")
            if not hsts.preload:
                missing.append("preload")
            self._add(
                findings,
                "HDR-014",
                "strict-transport-security",
                f"HSTS header lacks `{', '.join(missing)}` required for preload eligibility.",
                line=line,
            )

        return {
            "present": True,
            "max_age": hsts.max_age,
            "include_subdomains": hsts.include_subdomains,
            "preload": hsts.preload,
            "preload_eligible": hsts.preload_eligible,
        }

    # ---- Browser Hardening & Cross-Origin Isolation ----

    def _audit_browser_hardening(
        self,
        headers: dict[str, list[str]],
        line_map: dict[str, int],
        findings: list[HeaderFinding],
    ) -> bool:
        # HDR-015: X-Content-Type-Options: nosniff
        xcto = headers.get("x-content-type-options", [])
        if not xcto or xcto[0].strip().lower() != "nosniff":
            self._add(
                findings,
                "HDR-015",
                "x-content-type-options",
                "Header `X-Content-Type-Options` is missing or not set to `nosniff`.",
                line=line_map.get("x-content-type-options", 1),
            )

        # HDR-016: Referrer-Policy
        ref_vals = headers.get("referrer-policy", [])
        if not ref_vals:
            self._add(
                findings,
                "HDR-016",
                "referrer-policy",
                "Missing `Referrer-Policy` header.",
                line=1,
            )
        else:
            # Last valid token takes precedence per W3C Referrer Policy spec
            tokens = [t.strip().lower() for t in ref_vals[0].split(",") if t.strip()]
            effective_ref = tokens[-1] if tokens else ""
            if effective_ref in _UNSAFE_REFERRER_POLICIES or effective_ref not in _SAFE_REFERRER_POLICIES:
                self._add(
                    findings,
                    "HDR-016",
                    "referrer-policy",
                    f"`Referrer-Policy` value `{ref_vals[0]}` may leak sensitive URL paths cross-origin.",
                    line=line_map.get("referrer-policy", 1),
                )

        # HDR-017: Permissions-Policy
        if not headers.get("permissions-policy"):
            self._add(
                findings,
                "HDR-017",
                "permissions-policy",
                "Response omits `Permissions-Policy` to lock down unused browser hardware/API capabilities.",
                line=1,
            )

        # HDR-018: Cross-Origin Isolation (COOP, COEP, CORP)
        coop = (headers.get("cross-origin-opener-policy") or [""])[0].strip().lower()
        coep = (headers.get("cross-origin-embedder-policy") or [""])[0].strip().lower()
        corp = (headers.get("cross-origin-resource-policy") or [""])[0].strip().lower()

        missing_co: list[str] = []
        if coop not in ("same-origin", "same-origin-allow-popups"):
            missing_co.append("Cross-Origin-Opener-Policy")
        if coep not in ("require-corp", "credentialless"):
            missing_co.append("Cross-Origin-Embedder-Policy")
        if corp not in ("same-origin", "same-site", "cross-origin"):
            missing_co.append("Cross-Origin-Resource-Policy")

        if missing_co:
            self._add(
                findings,
                "HDR-018",
                "cross-origin-isolation",
                f"Incomplete cross-origin isolation headers; missing/weak: {', '.join(missing_co)}.",
                line=1,
            )

        cross_origin_isolated = (coop == "same-origin") and (coep in ("require-corp", "credentialless"))

        # HDR-019: Deprecated X-XSS-Protection enabled
        xxp = headers.get("x-xss-protection", [])
        if xxp and xxp[0].strip().startswith("1"):
            self._add(
                findings,
                "HDR-019",
                "x-xss-protection",
                f"Deprecated `X-XSS-Protection: {xxp[0]}` is enabled; remove it or set to `0`.",
                line=line_map.get("x-xss-protection", 1),
            )

        # HDR-020: Information disclosure headers
        for disc_h in _DISCLOSURE_HEADERS:
            if headers.get(disc_h):
                self._add(
                    findings,
                    "HDR-020",
                    disc_h,
                    f"Response exposes runtime technology banner via `{disc_h}: {headers[disc_h][0]}`.",
                    line=line_map.get(disc_h, 1),
                )
        server_vals = headers.get("server", [])
        if server_vals and _SERVER_VERSION_RE.search(server_vals[0]):
            self._add(
                findings,
                "HDR-020",
                "server",
                f"`Server` header discloses software version details (`{server_vals[0]}`).",
                line=line_map.get("server", 1),
            )

        return cross_origin_isolated

    # ---- CORS Configuration Audit ----

    def _audit_cors(
        self,
        headers: dict[str, list[str]],
        line_map: dict[str, int],
        findings: list[HeaderFinding],
    ) -> None:
        acao_vals = headers.get("access-control-allow-origin", [])
        if not acao_vals:
            return
        acao = acao_vals[0].strip()
        line = line_map.get("access-control-allow-origin", 1)
        acac = (headers.get("access-control-allow-credentials") or [""])[0].strip().lower() == "true"

        # HDR-021: * + credentials
        if acao == "*" and acac:
            self._add(
                findings,
                "HDR-021",
                "access-control-allow-origin",
                "Invalid and unsafe CORS combination: `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`.",
                line=line,
            )

        # HDR-022: null origin trust
        if acao.lower() == "null":
            self._add(
                findings,
                "HDR-022",
                "access-control-allow-origin",
                "CORS policy trusts `null` origin, exposing data to sandboxed contexts.",
                line=line,
            )

        # HDR-023: Untrusted probe origin reflected
        if self.request_origin and acao.lower() == self.request_origin.strip().lower():
            sev = Severity.CRITICAL if acac else Severity.HIGH
            self._add(
                findings,
                "HDR-023",
                "access-control-allow-origin",
                f"CORS header reflected untrusted probe Origin `{self.request_origin}` (credentials={acac}).",
                line=line,
                severity_override=sev,
            )

        # HDR-024: Specific origin without Vary: Origin
        if acao != "*":
            vary_vals = headers.get("vary", [])
            vary_tokens = {
                tok.strip().lower()
                for val in vary_vals
                for tok in val.split(",")
                if tok.strip()
            }
            if "origin" not in vary_tokens:
                self._add(
                    findings,
                    "HDR-024",
                    "vary",
                    f"`Access-Control-Allow-Origin: {acao}` is emitted without `Vary: Origin`, risking proxy cache cross-contamination.",
                    line=line_map.get("vary", line),
                )

    # ---- Set-Cookie Audit ----

    def _audit_cookies(
        self,
        headers: dict[str, list[str]],
        line_map: dict[str, int],
        findings: list[HeaderFinding],
    ) -> int:
        raw_cookies = headers.get("set-cookie", [])
        line = line_map.get("set-cookie", 1)
        for raw_c in raw_cookies:
            cookie = parse_set_cookie(raw_c)
            if not cookie.name:
                continue

            # HDR-025: Secure flag
            if not cookie.secure:
                self._add(
                    findings,
                    "HDR-025",
                    "set-cookie",
                    f"Cookie `{cookie.name}` is missing the `Secure` attribute.",
                    line=line,
                )

            # HDR-026: HttpOnly flag
            if not cookie.http_only:
                self._add(
                    findings,
                    "HDR-026",
                    "set-cookie",
                    f"Cookie `{cookie.name}` is missing the `HttpOnly` attribute.",
                    line=line,
                )

            # HDR-027: SameSite attribute & SameSite=None + Secure pairing
            if cookie.same_site is None:
                self._add(
                    findings,
                    "HDR-027",
                    "set-cookie",
                    f"Cookie `{cookie.name}` omits explicit `SameSite` attribute.",
                    line=line,
                    severity_override=Severity.MEDIUM,
                )
            else:
                ss = cookie.same_site.strip().lower()
                if ss not in ("strict", "lax", "none"):
                    self._add(
                        findings,
                        "HDR-027",
                        "set-cookie",
                        f"Cookie `{cookie.name}` uses unrecognized `SameSite={cookie.same_site}` value.",
                        line=line,
                        severity_override=Severity.MEDIUM,
                    )
                elif ss == "none" and not cookie.secure:
                    self._add(
                        findings,
                        "HDR-027",
                        "set-cookie",
                        f"Cookie `{cookie.name}` sets `SameSite=None` without the mandatory `Secure` attribute.",
                        line=line,
                        severity_override=Severity.HIGH,
                    )

            # HDR-028: __Host- and __Secure- prefix compliance
            if cookie.name.startswith("__Host-"):
                violations: list[str] = []
                if not cookie.secure:
                    violations.append("missing Secure")
                if cookie.domain is not None:
                    violations.append(f"must not specify Domain={cookie.domain}")
                if cookie.path != "/":
                    violations.append(f"must set Path=/ (got {cookie.path!r})")
                if violations:
                    self._add(
                        findings,
                        "HDR-028",
                        "set-cookie",
                        f"Cookie `{cookie.name}` violates `__Host-` prefix rules: {', '.join(violations)}.",
                        line=line,
                    )
            elif cookie.name.startswith("__Secure-") and not cookie.secure:
                self._add(
                    findings,
                    "HDR-028",
                    "set-cookie",
                    f"Cookie `{cookie.name}` uses `__Secure-` prefix without the `Secure` attribute.",
                    line=line,
                )

        return len(raw_cookies)


# ---------------------------------------------------------------------------
# Report Formatters (JSON, Markdown, SARIF 2.1.0)
# ---------------------------------------------------------------------------


def format_json_report(report: HeaderAuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_markdown_report(report: HeaderAuditReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"# HTTP & CSP Security Headers Audit — {status}",
        "",
        f"- **Target:** `{report.target}` | **Profile:** `{report.profile}`",
        f"- **Security Score:** `{report.score}/100` (**Grade {report.grade}**, min required `{report.min_score}`)",
        f"- **Gate Threshold:** `{report.fail_on.value}` | **Headers Inspected:** `{report.headers_count}` | **Cookies:** `{report.cookies_inspected}`",
        f"- **Cross-Origin Isolated:** `{report.cross_origin_isolated}` | **HSTS Preload Eligible:** `{report.hsts_summary.get('preload_eligible', False)}`",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
        f"| CRITICAL | {report.severity_counts['CRITICAL']} |",
        f"| HIGH | {report.severity_counts['HIGH']} |",
        f"| MEDIUM | {report.severity_counts['MEDIUM']} |",
        f"| LOW | {report.severity_counts['LOW']} |",
        "",
    ]

    if report.findings:
        lines.extend([
            "## Findings",
            "",
            "| Rule | Severity | Header | Summary |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for f in report.findings:
            lines.append(f"| `{f.rule_id}` | **{f.severity.value}** | `{f.header}` | {f.message} |")
        lines.append("")
    else:
        lines.append("All HTTP security header checks passed with Grade A+.")
        lines.append("")

    return "\n".join(lines)


def format_sarif_report(report: HeaderAuditReport) -> str:
    rules_payload = []
    for rule_id in sorted(HEADER_RULES):
        r = HEADER_RULES[rule_id]
        rules_payload.append({
            "id": r.rule_id,
            "name": r.title.replace(" ", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {
                "text": r.remediation,
                "markdown": f"**Category:** {r.category}\n\n**Remediation:** {r.remediation}",
            },
            "defaultConfiguration": {"level": SEVERITY_SARIF_LEVEL[r.severity]},
            "properties": {
                "tags": ["security", "http-headers", "csp", "browser-hardening"],
                "security-severity": SEVERITY_CVSS_HINT[r.severity],
            },
        })

    uri = report.target.lstrip("/") if report.target != "<memory>" else "headers.txt"
    results_payload = []
    for f in report.findings:
        results_payload.append({
            "ruleId": f.rule_id,
            "level": SEVERITY_SARIF_LEVEL[f.severity],
            "message": {"text": f"[{f.header}] {f.message} Remediation: {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
            "properties": {
                "severity": f.severity.value,
                "header": f.header,
                "category": f.category,
            },
        })

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


# ---------------------------------------------------------------------------
# Command-Line Interface
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="http_security_headers_auditor",
        description="Zero-dependency HTTP & CSP3 security headers auditor and hardened baseline generator.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="",
        help="Path to raw HTTP response headers file or JSON header map.",
    )
    parser.add_argument(
        "--profile",
        choices=("strict-spa", "api", "static-docs"),
        default="strict-spa",
        help="Application security profile (default: strict-spa).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "sarif"),
        default="markdown",
        help="Output report format (default: markdown).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default="HIGH",
        help="Minimum severity that triggers exit code 1 (default: HIGH).",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=80,
        help="Minimum acceptable 0-100 score before failing gate (default: 80).",
    )
    parser.add_argument(
        "--request-origin",
        default="",
        help="Optional untrusted probe Origin header sent when testing CORS reflection.",
    )
    parser.add_argument(
        "--generate-baseline",
        choices=("strict-spa", "api", "static-docs"),
        default="",
        help="Print a hardened Grade A+ header template as JSON and exit 0.",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Optional output file path. Prints to stdout when omitted.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.generate_baseline:
        baseline = generate_baseline_headers(args.generate_baseline)
        rendered = json.dumps(baseline, indent=2)
        if args.output:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return 0

    if not args.target:
        print("ERROR: Provide a header file path or use --generate-baseline.", file=sys.stderr)
        return 2

    auditor = HttpSecurityHeadersAuditor(
        profile=args.profile,
        fail_on=Severity[args.fail_on],
        min_score=args.min_score,
        request_origin=args.request_origin or None,
    )

    try:
        report = auditor.audit_file(args.target)
    except HeaderParseError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = format_json_report(report)
    elif args.format == "sarif":
        rendered = format_sarif_report(report)
    else:
        rendered = format_markdown_report(report)

    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"ERROR: Unable to write output file: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
