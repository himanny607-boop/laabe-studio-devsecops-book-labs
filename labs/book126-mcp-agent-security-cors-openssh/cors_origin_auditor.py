#!/usr/bin/env python3
"""
CORS Origin Reflection & Browser Boundary Auditor (Zero-Dependency Python 3.11+)
Companion Reference Implementation for Book126 / LS-59 / tool_93.

Implements 20 deterministic rules (CORS-001 .. CORS-020):
- Dynamic Origin reflection and credentialed wildcard validation
- Null origin and insecure HTTP origin enforcement
- Regex prefix/suffix/dot-escape bypass matrix probing
- Vary: Origin CDN cache-poisoning defense
- Preflight methods, sensitive headers, Max-Age caps, and Private Network Access (PNA) checks
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse


@dataclass(frozen=True)
class CorsFinding:
    rule_id: str
    severity: str
    domain: str
    target: str
    message: str
    remediation: str
    cwe: str = "CWE-942"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "domain": self.domain,
            "target": self.target,
            "message": self.message,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


DANGEROUS_METHODS = frozenset({"TRACE", "TRACK", "CONNECT", "DEBUG"})
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
SENSITIVE_EXPOSED_HEADERS = frozenset({
    "authorization", "set-cookie", "x-api-key", "x-auth-token", "x-csrf-token", "proxy-authorization"
})


def evaluate_origin_policy(policy: Dict[str, Any], request_origin: str) -> Dict[str, str]:
    """
    Simulate how a server/gateway CORS policy responds to a given Origin header.
    Supports exact allowlists, regex patterns, reflect_origin flags, and wildcard modes.
    """
    headers: Dict[str, str] = {}
    allow_creds = bool(policy.get("allow_credentials", False))
    allow_methods = policy.get("allow_methods", ["GET", "HEAD"])
    allow_headers = policy.get("allow_headers", [])
    expose_headers = policy.get("expose_headers", [])
    max_age = policy.get("max_age")
    vary = list(policy.get("vary", []))

    matched_acao: Optional[str] = None
    if policy.get("reflect_origin") is True:
        matched_acao = request_origin
    elif "*" in policy.get("allowed_origins", []):
        matched_acao = "*"
    else:
        for allowed in policy.get("allowed_origins", []):
            if allowed == request_origin:
                matched_acao = request_origin
                break
        if matched_acao is None:
            for pattern in policy.get("allowed_origin_regexes", []):
                try:
                    if re.search(pattern, request_origin):
                        matched_acao = request_origin
                        break
                except re.error:
                    continue

    if matched_acao is not None:
        headers["Access-Control-Allow-Origin"] = matched_acao
    if allow_creds:
        headers["Access-Control-Allow-Credentials"] = "true"
    if allow_methods:
        headers["Access-Control-Allow-Methods"] = ", ".join(allow_methods)
    if allow_headers:
        headers["Access-Control-Allow-Headers"] = ", ".join(allow_headers)
    if expose_headers:
        headers["Access-Control-Expose-Headers"] = ", ".join(expose_headers)
    if max_age is not None:
        headers["Access-Control-Max-Age"] = str(max_age)
    if policy.get("allow_private_network") is True:
        headers["Access-Control-Allow-Private-Network"] = "true"
    if vary:
        headers["Vary"] = ", ".join(vary)
    return headers


def build_adversarial_origins(trusted_origins: List[str]) -> List[Tuple[str, str]]:
    """Construct adversarial Origin test cases targeting common parser/regex mistakes."""
    probes: List[Tuple[str, str]] = [
        ("arbitrary-external", "https://attacker.invalid"),
        ("null-origin", "null"),
        ("file-origin", "file://"),
    ]
    for orig in trusted_origins:
        parsed = urlparse(orig)
        host = parsed.hostname or ""
        if not host:
            continue
        probes.extend([
            ("suffix-bypass", f"https://{host}.attacker.invalid"),
            ("prefix-bypass", f"https://evil-{host}"),
            ("dot-unescaped", f"https://{host.replace('.', 'x')}"),
            ("http-downgrade", f"http://{host}"),
            ("userinfo-confusion", f"https://{host}@attacker.invalid"),
            ("subdomain-wildcard", f"https://untrusted.sub.{host}"),
        ])
    return probes


def audit_cors_policy(
    policy: Dict[str, Any],
    target_name: str = "edge-api",
    trusted_origins: Optional[List[str]] = None,
    responder: Optional[Callable[[str], Dict[str, str]]] = None,
) -> List[CorsFinding]:
    """Run all 20 deterministic CORS security rules (CORS-001 .. CORS-020)."""
    findings: List[CorsFinding] = []
    allowed_origins = [str(o) for o in policy.get("allowed_origins", [])]
    regexes = [str(r) for r in policy.get("allowed_origin_regexes", [])]
    allow_creds = bool(policy.get("allow_credentials", False))
    allow_methods = [str(m).upper() for m in policy.get("allow_methods", [])]
    allow_headers = [str(h) for h in policy.get("allow_headers", [])]
    expose_headers = [str(h) for h in policy.get("expose_headers", [])]
    vary_headers = [v.strip().lower() for v in policy.get("vary", [])]
    max_age = policy.get("max_age")
    is_authenticated_api = bool(policy.get("authenticated_api", allow_creds))
    eval_fn = responder or (lambda o: evaluate_origin_policy(policy, o))

    canonical_trusted = trusted_origins or [
        o for o in allowed_origins if o.startswith("https://") and "*" not in o
    ] or ["https://app.example.com"]

    # CORS-001: Blind Origin reflection (reflect_origin=true or arbitrary origin echoed)
    arb_resp = eval_fn("https://attacker.invalid")
    if policy.get("reflect_origin") is True or arb_resp.get("Access-Control-Allow-Origin") == "https://attacker.invalid":
        sev = "CRITICAL" if allow_creds or is_authenticated_api else "HIGH"
        findings.append(CorsFinding(
            "CORS-001", sev, "cors", target_name,
            "Server blindly reflects arbitrary untrusted Origin ('https://attacker.invalid') in Access-Control-Allow-Origin.",
            "Replace dynamic Origin reflection with an exact, case-normalized HTTPS allowlist lookup.",
            "CWE-942",
        ))

    # CORS-002: Wildcard '*' combined with Access-Control-Allow-Credentials: true
    if "*" in allowed_origins and allow_creds:
        findings.append(CorsFinding(
            "CORS-002", "CRITICAL", "cors", target_name,
            "Invalid and dangerous combination: Access-Control-Allow-Origin '*' with Access-Control-Allow-Credentials: true.",
            "Never pair '*' with credentials; return an exact matched HTTPS origin from a strict allowlist.",
            "CWE-942",
        ))

    # CORS-003: Wildcard '*' on authenticated or sensitive API
    if "*" in allowed_origins and is_authenticated_api and not allow_creds:
        findings.append(CorsFinding(
            "CORS-003", "HIGH", "cors", target_name,
            "Wildcard '*' Access-Control-Allow-Origin enabled on an authenticated/sensitive API.",
            "Restrict CORS origins to explicitly vetted first-party frontends.",
            "CWE-942",
        ))

    # CORS-004: Null origin permitted (sandboxed iframe / data: / file: exploit)
    null_resp = eval_fn("null")
    if "null" in [o.lower() for o in allowed_origins] or null_resp.get("Access-Control-Allow-Origin") == "null":
        findings.append(CorsFinding(
            "CORS-004", "CRITICAL", "cors", target_name,
            "Policy permits 'null' Origin, enabling sandboxed-iframe cross-origin credential theft.",
            "Explicitly reject Origin: null in all production API routes.",
            "CWE-942",
        ))

    # CORS-005: Regex suffix bypass (missing end anchor $)
    # CORS-006: Regex prefix bypass (missing start anchor ^)
    # CORS-007: Regex unescaped dot (example.com matches examplexcom)
    # CORS-008: HTTP plaintext origin downgrade accepted
    # CORS-009: Userinfo URL confusion (https://trusted@attacker.invalid)
    seen_bypass: set[str] = set()
    for probe_kind, probe_origin in build_adversarial_origins(canonical_trusted):
        resp = eval_fn(probe_origin)
        if resp.get("Access-Control-Allow-Origin") == probe_origin:
            if probe_kind == "suffix-bypass" and "CORS-005" not in seen_bypass:
                seen_bypass.add("CORS-005")
                findings.append(CorsFinding(
                    "CORS-005", "CRITICAL", "cors", target_name,
                    f"Origin allowlist suffers suffix bypass: '{probe_origin}' was accepted.",
                    "Anchor regex patterns with ^...$ or parse origins via urllib.parse.urlparse and compare exact (scheme, hostname, port).",
                    "CWE-942",
                ))
            elif probe_kind == "prefix-bypass" and "CORS-006" not in seen_bypass:
                seen_bypass.add("CORS-006")
                findings.append(CorsFinding(
                    "CORS-006", "CRITICAL", "cors", target_name,
                    f"Origin allowlist suffers prefix bypass: '{probe_origin}' was accepted.",
                    "Anchor regex patterns with ^https:// and disallow arbitrary hostname prefixes.",
                    "CWE-942",
                ))
            elif probe_kind == "dot-unescaped" and "CORS-007" not in seen_bypass:
                seen_bypass.add("CORS-007")
                findings.append(CorsFinding(
                    "CORS-007", "HIGH", "cors", target_name,
                    f"Origin regex has unescaped dot metacharacter: '{probe_origin}' was accepted.",
                    "Escape literal dots (\\.) in origin regexes or avoid regexes entirely in favor of exact set lookup.",
                    "CWE-185",
                ))
            elif probe_kind == "http-downgrade" and "CORS-008" not in seen_bypass:
                seen_bypass.add("CORS-008")
                findings.append(CorsFinding(
                    "CORS-008", "HIGH", "cors", target_name,
                    f"Insecure plaintext HTTP origin '{probe_origin}' accepted, enabling active MITM origin takeover.",
                    "Require https:// scheme for all production origins.",
                    "CWE-319",
                ))
            elif probe_kind == "userinfo-confusion" and "CORS-009" not in seen_bypass:
                seen_bypass.add("CORS-009")
                findings.append(CorsFinding(
                    "CORS-009", "CRITICAL", "cors", target_name,
                    f"Origin parser vulnerable to userinfo confusion: '{probe_origin}' was accepted.",
                    "Reject any Origin containing '@', path, query, or fragment components.",
                    "CWE-20",
                ))

    # CORS-010: Plaintext http:// or wildcard-subdomain origins statically listed
    for orig in allowed_origins:
        if orig.startswith("http://") and not re.match(r"^http://(localhost|127\.0\.0\.1)(:\d+)?$", orig):
            findings.append(CorsFinding(
                "CORS-010", "HIGH", "cors", target_name,
                f"Static allowlist contains plaintext HTTP origin '{orig}'.",
                "Migrate static allowlist entries to HTTPS-only origins.",
                "CWE-319",
            ))
        elif orig != "*" and "*" in orig:
            findings.append(CorsFinding(
                "CORS-010", "MEDIUM", "cors", target_name,
                f"Static allowlist entry '{orig}' uses non-standard wildcard syntax unsupported by browsers.",
                "Enumerate explicit HTTPS origins instead of wildcard strings.",
                "CWE-942",
            ))

    # CORS-011: Missing Vary: Origin header on dynamic allowlist (CDN/proxy cache poisoning)
    is_dynamic = len(allowed_origins) > 1 or len(regexes) > 0 or policy.get("reflect_origin") is True
    if is_dynamic and "origin" not in vary_headers:
        findings.append(CorsFinding(
            "CORS-011", "HIGH", "cors", target_name,
            "Dynamic Access-Control-Allow-Origin policy omits 'Vary: Origin', risking CDN cache poisoning across tenants.",
            "Always emit 'Vary: Origin' whenever ACAO varies by request Origin.",
            "CWE-444",
        ))

    # CORS-012: Dangerous or wildcard Access-Control-Allow-Methods
    if "*" in allow_methods:
        findings.append(CorsFinding(
            "CORS-012", "HIGH", "cors", target_name,
            "Access-Control-Allow-Methods uses wildcard '*', exposing unnecessary HTTP verbs.",
            "Explicitly enumerate only required HTTP methods (e.g., GET, POST).",
            "CWE-749",
        ))
    bad_methods = sorted(DANGEROUS_METHODS.intersection(allow_methods))
    if bad_methods:
        findings.append(CorsFinding(
            "CORS-012", "HIGH", "cors", target_name,
            f"Dangerous HTTP methods allowed via CORS preflight: {', '.join(bad_methods)}.",
            "Remove TRACE, TRACK, CONNECT, and DEBUG from Access-Control-Allow-Methods.",
            "CWE-749",
        ))

    # CORS-013: Wildcard Access-Control-Allow-Headers with credentials or broad scope
    if "*" in allow_headers:
        sev = "HIGH" if allow_creds else "MEDIUM"
        findings.append(CorsFinding(
            "CORS-013", sev, "cors", target_name,
            "Access-Control-Allow-Headers uses wildcard '*' instead of explicit header allowlist.",
            "List exact required request headers (e.g., Content-Type, X-Request-ID) and avoid '*' with credentials.",
            "CWE-942",
        ))

    # CORS-014: Sensitive headers exposed to cross-origin JS via Access-Control-Expose-Headers
    exposed_lower = {h.strip().lower() for h in expose_headers}
    if "*" in exposed_lower:
        findings.append(CorsFinding(
            "CORS-014", "HIGH", "cors", target_name,
            "Access-Control-Expose-Headers uses wildcard '*', risking exposure of internal/auth response headers.",
            "Expose only non-sensitive metadata headers such as X-Request-ID or RateLimit-Remaining.",
            "CWE-200",
        ))
    leaked = sorted(SENSITIVE_EXPOSED_HEADERS.intersection(exposed_lower))
    if leaked:
        findings.append(CorsFinding(
            "CORS-014", "CRITICAL", "cors", target_name,
            f"Sensitive authentication/token headers exposed to browser JS: {', '.join(leaked)}.",
            "Remove Authorization, Set-Cookie, X-Api-Key, and CSRF tokens from Access-Control-Expose-Headers.",
            "CWE-200",
        ))

    # CORS-015: Excessive or negative Access-Control-Max-Age
    if max_age is None:
        findings.append(CorsFinding(
            "CORS-015", "LOW", "cors", target_name,
            "Access-Control-Max-Age not configured, causing unnecessary preflight latency on every request.",
            "Set Access-Control-Max-Age between 300 and 600 seconds for balanced security and performance.",
            "CWE-400",
        ))
    elif not isinstance(max_age, int) or max_age < 0 or max_age > 86400:
        findings.append(CorsFinding(
            "CORS-015", "MEDIUM", "cors", target_name,
            f"Access-Control-Max-Age ({max_age}) is invalid or exceeds 86400s, delaying emergency policy revocation.",
            "Cap Access-Control-Max-Age at <= 600s (max 86400s) so CORS revocations propagate rapidly.",
            "CWE-613",
        ))

    # CORS-016: Private Network Access (PNA) enabled unconditionally
    if policy.get("allow_private_network") is True and ("*" in allowed_origins or policy.get("reflect_origin") is True or len(regexes) > 0):
        findings.append(CorsFinding(
            "CORS-016", "CRITICAL", "cors", target_name,
            "Access-Control-Allow-Private-Network: true combined with permissive Origin policy enables intranet CSRF/SSRF from public sites.",
            "Disable Access-Control-Allow-Private-Network or restrict strictly to pinned internal HTTPS origins.",
            "CWE-918",
        ))

    # CORS-017: Unanchored or overly greedy Origin regex syntax check
    for rx in regexes:
        if not (rx.startswith("^") and rx.endswith("$")):
            findings.append(CorsFinding(
                "CORS-017", "HIGH", "cors", target_name,
                f"Origin regex '{rx}' lacks strict ^...$ start/end anchors.",
                "Always anchor regex patterns with ^ and $, or replace regexes with an exact set of canonical origins.",
                "CWE-185",
            ))
        if ".*" in rx or ".+" in rx:
            findings.append(CorsFinding(
                "CORS-017", "HIGH", "cors", target_name,
                f"Origin regex '{rx}' contains greedy wildcard '.*'/'.+' risking subdomain takeover or ReDoS.",
                "Replace greedy wildcards with bounded label character classes or an exact origin allowlist.",
                "CWE-1333",
            ))

    # CORS-018: Credentialed mutating methods without CSRF / custom-header preflight enforcement
    if allow_creds and MUTATING_METHODS.intersection(allow_methods):
        if policy.get("require_csrf_or_custom_header") is not True:
            findings.append(CorsFinding(
                "CORS-018", "HIGH", "cors", target_name,
                "Credentialed mutating CORS endpoints do not enforce anti-CSRF tokens or non-simple custom headers.",
                "Enforce SameSite=Lax/Strict cookies plus anti-CSRF token or required custom header (e.g., X-Requested-With / JSON Content-Type).",
                "CWE-352",
            ))

    # CORS-019: Malformed origin entries (trailing slash, path, or query in allowlist)
    for orig in allowed_origins:
        if orig in ("*", "null"):
            continue
        parsed = urlparse(orig)
        if parsed.path not in ("", None) or parsed.query or parsed.fragment:
            findings.append(CorsFinding(
                "CORS-019", "MEDIUM", "cors", target_name,
                f"Allowlist entry '{orig}' contains path/trailing-slash/query; browsers send scheme://host[:port] only.",
                "Normalize allowlist origins to exact 'https://hostname[:port]' without trailing slashes.",
                "CWE-20",
            ))

    # CORS-020: Localhost development origins left in production CORS policy
    if policy.get("environment", "production").lower() == "production":
        for orig in allowed_origins:
            if re.match(r"^https?://(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?$", orig):
                findings.append(CorsFinding(
                    "CORS-020", "HIGH", "cors", target_name,
                    f"Development loopback origin '{orig}' left in production CORS allowlist.",
                    "Strip localhost/127.0.0.1 origins from production deployment configs via CI gate.",
                    "CWE-489",
                ))

    return findings
