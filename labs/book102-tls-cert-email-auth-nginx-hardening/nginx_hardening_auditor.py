#!/usr/bin/env python3
"""Zero-Dependency Nginx Configuration Lexer, Block AST Parser & Hardening Auditor.

Implements a pure Python 3.11+ standard-library lexical analyzer and recursive
block AST parser for Nginx configurations (`events`, `http`, `server`,
`location`, `upstream`, `if`, `limit_except`), directive inheritance modeling
(including the classic `add_header` child-block shadowing trap), twenty
deterministic hardening rules (NGX-001 through NGX-020), a Grade A+ TLS 1.3 +
Reverse-Proxy template generator, 0-100 risk scoring, and JSON / Markdown /
SARIF 2.1.0 reporting.

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 -B nginx_hardening_auditor.py <nginx.conf> [options]
    PYTHONDONTWRITEBYTECODE=1 python3 -B nginx_hardening_auditor.py --generate-template app.example.com

Exit codes:
    0 - Policy check passed (no findings >= --fail-on threshold and score >= --min-score)
    1 - Policy violation detected
    2 - Nginx configuration syntax error or I/O error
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

TOOL_NAME = "NginxGuard-ZeroDep"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SECURITY_HEADER_NAMES: set[str] = {
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
    "referrer-policy",
}

DEPRECATED_SSL_PROTOCOLS: set[str] = {
    "sslv2",
    "sslv3",
    "tlsv1",
    "tlsv1.0",
    "tlsv1.1",
}

WEAK_CIPHER_SUBSTRINGS: tuple[str, ...] = (
    "RC4",
    "3DES",
    "DES-CBC",
    "MD5",
    "ANULL",
    "ENULL",
    "EXPORT",
    "EXP",
    "ADH",
    "AECDH",
    "IDEA",
    "SEED",
)


class Severity(str, Enum):
    """Normalized severity levels for Nginx configuration findings."""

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
    Severity.CRITICAL: "9.1",
    Severity.HIGH: "7.4",
    Severity.MEDIUM: "5.3",
    Severity.LOW: "2.6",
}


class NginxParseError(Exception):
    """Raised when an Nginx configuration cannot be lexed or parsed."""


# ---------------------------------------------------------------------------
# Nginx Configuration Lexer & Recursive Block AST
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NginxToken:
    kind: str  # WORD, SEMI, LBRACE, RBRACE, EOF
    value: str
    line: int
    col: int


@dataclass
class NginxDirective:
    name: str
    args: list[str]
    line: int
    children: list["NginxDirective"] = field(default_factory=list)
    is_block: bool = False

    def find_all(self, name: str) -> list["NginxDirective"]:
        return [c for c in self.children if c.name == name]

    def find_last(self, name: str) -> "NginxDirective | None":
        matches = self.find_all(name)
        return matches[-1] if matches else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "args": self.args,
            "line": self.line,
            "is_block": self.is_block,
            "children": [c.to_dict() for c in self.children],
        }


def lex_nginx(source: str) -> list[NginxToken]:
    """Tokenize an Nginx config file preserving comments, quoted strings, and line numbers."""
    text = source.replace("\r\n", "\n").replace("\r", "\n")
    tokens: list[NginxToken] = []
    i = 0
    n = len(text)
    line = 1
    col = 1

    while i < n:
        ch = text[i]
        if ch in " \t\f\v":
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
                col += 1
            continue
        if ch == ";":
            tokens.append(NginxToken("SEMI", ";", line, col))
            i += 1
            col += 1
            continue
        if ch == "{":
            tokens.append(NginxToken("LBRACE", "{", line, col))
            i += 1
            col += 1
            continue
        if ch == "}":
            tokens.append(NginxToken("RBRACE", "}", line, col))
            i += 1
            col += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            start_line, start_col = line, col
            i += 1
            col += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    buf.append(nxt)
                    i += 2
                    col += 2
                    continue
                if c == quote:
                    i += 1
                    col += 1
                    closed = True
                    break
                if c == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                buf.append(c)
                i += 1
            if not closed:
                raise NginxParseError(
                    f"Unterminated {quote}-quoted string starting at line {start_line}, col {start_col}"
                )
            tokens.append(NginxToken("WORD", "".join(buf), start_line, start_col))
            continue

        # Unquoted word (may include regex like ~ /\. or variables like ${host})
        start_line, start_col = line, col
        buf = []
        brace_depth = 0
        while i < n:
            c = text[i]
            if c == "\\" and i + 1 < n and text[i + 1] != "\n":
                buf.append(c)
                buf.append(text[i + 1])
                i += 2
                col += 2
                continue
            if c == "$" and i + 1 < n and text[i + 1] == "{":
                brace_depth += 1
                buf.append("${")
                i += 2
                col += 2
                continue
            if brace_depth > 0 and c == "}":
                brace_depth -= 1
                buf.append(c)
                i += 1
                col += 1
                continue
            if brace_depth == 0 and c in " \t\f\v\n;{}#":
                break
            buf.append(c)
            i += 1
            col += 1
        tokens.append(NginxToken("WORD", "".join(buf), start_line, start_col))

    tokens.append(NginxToken("EOF", "", line, col))
    return tokens


def parse_nginx(source: str) -> NginxDirective:
    """Parse an Nginx configuration string into a synthetic root NginxDirective AST."""
    tokens = lex_nginx(source)
    pos = 0

    def parse_block_items(stop_on_rbrace: bool) -> list[NginxDirective]:
        nonlocal pos
        items: list[NginxDirective] = []
        while pos < len(tokens):
            tok = tokens[pos]
            if tok.kind == "EOF":
                if stop_on_rbrace:
                    raise NginxParseError(f"Unexpected EOF: missing closing '}}' near line {tok.line}")
                break
            if tok.kind == "RBRACE":
                if not stop_on_rbrace:
                    raise NginxParseError(f"Unexpected closing '}}' at line {tok.line}, col {tok.col}")
                pos += 1
                break
            if tok.kind == "SEMI":
                pos += 1
                continue
            if tok.kind != "WORD":
                raise NginxParseError(f"Expected directive name at line {tok.line}, got {tok.kind}")

            name = tok.value
            dline = tok.line
            pos += 1
            args: list[str] = []
            while pos < len(tokens) and tokens[pos].kind == "WORD":
                args.append(tokens[pos].value)
                pos += 1

            if pos >= len(tokens):
                raise NginxParseError(f"Unterminated directive {name!r} at line {dline}")

            nxt = tokens[pos]
            if nxt.kind == "SEMI":
                pos += 1
                items.append(NginxDirective(name=name, args=args, line=dline, is_block=False))
            elif nxt.kind == "LBRACE":
                pos += 1
                children = parse_block_items(stop_on_rbrace=True)
                items.append(
                    NginxDirective(name=name, args=args, line=dline, children=children, is_block=True)
                )
            else:
                raise NginxParseError(
                    f"Expected ';' or '{{' after directive {name!r} at line {dline}, got {nxt.kind} (line {nxt.line})"
                )
        return items

    root_children = parse_block_items(stop_on_rbrace=False)
    return NginxDirective(name="<root>", args=[], line=1, children=root_children, is_block=True)


# ---------------------------------------------------------------------------
# Rule Catalog (NGX-001 through NGX-020)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NginxRule:
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str


NGINX_RULES: dict[str, NginxRule] = {
    "NGX-001": NginxRule(
        "NGX-001",
        "Deprecated TLS/SSL Protocols Enabled",
        Severity.CRITICAL,
        "TLS",
        "ssl_protocols includes SSLv2, SSLv3, TLSv1, or TLSv1.1, exposing clients to downgrade attacks.",
        "Set `ssl_protocols TLSv1.2 TLSv1.3;` (or `TLSv1.3` only where client compatibility permits).",
    ),
    "NGX-002": NginxRule(
        "NGX-002",
        "Missing Explicit ssl_protocols on HTTPS Server",
        Severity.HIGH,
        "TLS",
        "TLS server relies on build defaults instead of pinning TLSv1.2 and TLSv1.3 explicitly.",
        "Explicitly declare `ssl_protocols TLSv1.2 TLSv1.3;` in `http` or `server` scope.",
    ),
    "NGX-003": NginxRule(
        "NGX-003",
        "Weak ssl_ciphers or Missing Strong Cipher Policy",
        Severity.HIGH,
        "TLS",
        "ssl_ciphers permits RC4, 3DES, MD5, NULL, EXPORT, ADH, or CBC/SHA1 suites (or is unconfigured for TLSv1.2).",
        "Configure AEAD-only ECDHE suites (`ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256`).",
    ),
    "NGX-004": NginxRule(
        "NGX-004",
        "Missing OCSP Stapling Configuration",
        Severity.MEDIUM,
        "TLS",
        "HTTPS server omits `ssl_stapling on;` and `ssl_stapling_verify on;`.",
        "Enable `ssl_stapling on;`, `ssl_stapling_verify on;`, and `ssl_trusted_certificate`.",
    ),
    "NGX-005": NginxRule(
        "NGX-005",
        "Missing or Weak Strict-Transport-Security (HSTS) Header",
        Severity.HIGH,
        "Headers",
        "HTTPS server lacks HSTS or sets max-age below 31536000 seconds (1 year).",
        "Add `add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\" always;`.",
    ),
    "NGX-006": NginxRule(
        "NGX-006",
        "Missing X-Content-Type-Options: nosniff Header",
        Severity.MEDIUM,
        "Headers",
        "Responses omit `X-Content-Type-Options: nosniff`, allowing MIME confusion attacks.",
        "Add `add_header X-Content-Type-Options \"nosniff\" always;`.",
    ),
    "NGX-007": NginxRule(
        "NGX-007",
        "Missing Clickjacking Defense (X-Frame-Options / CSP frame-ancestors)",
        Severity.MEDIUM,
        "Headers",
        "Neither `X-Frame-Options` nor CSP `frame-ancestors` is enforced on responses.",
        "Add `add_header X-Frame-Options \"DENY\" always;` and CSP `frame-ancestors 'none'`.",
    ),
    "NGX-008": NginxRule(
        "NGX-008",
        "Nginx add_header Inheritance Shadowing Trap or Missing 'always'",
        Severity.HIGH,
        "Headers",
        "A child block defines `add_header` (wiping all parent security headers) or omits the `always` flag on security headers.",
        "Include a shared security-headers snippet in every child block that calls `add_header` and append `always` to all security headers.",
    ),
    "NGX-009": NginxRule(
        "NGX-009",
        "Server Version Banner Exposed (server_tokens Not Off)",
        Severity.MEDIUM,
        "Hardening",
        "Nginx exposes exact version numbers in Server headers and default error pages unless `server_tokens off;` is set.",
        "Set `server_tokens off;` in the `http` block.",
    ),
    "NGX-010": NginxRule(
        "NGX-010",
        "Upstream HTTPS proxy_pass Without TLS Certificate Verification",
        Severity.HIGH,
        "Reverse-Proxy",
        "Nginx proxies to an `https://` upstream without `proxy_ssl_verify on;` and `proxy_ssl_trusted_certificate`.",
        "Enable `proxy_ssl_verify on;`, `proxy_ssl_verify_depth 2;`, and `proxy_ssl_trusted_certificate /etc/ssl/certs/ca-bundle.crt;`.",
    ),
    "NGX-011": NginxRule(
        "NGX-011",
        "Dangerous Variable-Interpolated proxy_pass (SSRF / Open Proxy)",
        Severity.CRITICAL,
        "Reverse-Proxy",
        "proxy_pass interpolates user-controlled variables ($arg_, $http_, $cookie_, or untrusted host variable).",
        "Bind `proxy_pass` strictly to named `upstream` blocks or fixed internal origin URLs.",
    ),
    "NGX-012": NginxRule(
        "NGX-012",
        "Missing Request Rate Limiting (limit_req_zone / limit_req)",
        Severity.HIGH,
        "Availability",
        "Configuration lacks `limit_req_zone` and `limit_req` protection against brute-force and Layer-7 floods.",
        "Define `limit_req_zone $binary_remote_addr zone=api_limit:10m rate=20r/s;` in `http` and apply `limit_req`.",
    ),
    "NGX-013": NginxRule(
        "NGX-013",
        "Missing or Excessive client_max_body_size Limit",
        Severity.MEDIUM,
        "Availability",
        "Missing `client_max_body_size`, unlimited (`0`), or > 50m invites request-body memory/disk exhaustion.",
        "Explicitly cap `client_max_body_size 10m;` (or smaller for JSON APIs).",
    ),
    "NGX-014": NginxRule(
        "NGX-014",
        "Incomplete Slowloris Timeout Hardening",
        Severity.MEDIUM,
        "Availability",
        "Missing explicit `client_body_timeout`, `client_header_timeout`, `keepalive_timeout`, or `send_timeout`.",
        "Set tight timeouts (e.g., `client_body_timeout 10s; client_header_timeout 10s; keepalive_timeout 15s; send_timeout 10s;`).",
    ),
    "NGX-015": NginxRule(
        "NGX-015",
        "Directory Listing Enabled (autoindex on)",
        Severity.HIGH,
        "Exposure",
        "`autoindex on;` exposes server filesystem layouts, backups, and unlinked files.",
        "Remove `autoindex on;` or explicitly set `autoindex off;`.",
    ),
    "NGX-016": NginxRule(
        "NGX-016",
        "Hidden Dotfiles (.git, .env, .htaccess) Not Explicitly Denied",
        Severity.CRITICAL,
        "Exposure",
        "Server lacks a `location ~ /\\.` (or `.git`/`.env`) block denying access to hidden metadata/secret files.",
        "Add `location ~ /\\.(?!well-known) { deny all; return 404; }` inside every serving `server` block.",
    ),
    "NGX-017": NginxRule(
        "NGX-017",
        "Unencrypted HTTP Port 80 Serves Traffic Without HTTPS Redirect",
        Severity.HIGH,
        "TLS",
        "A port 80 `server` block serves application routes instead of issuing a `301` redirect to `https://`.",
        "Dedicate port 80 exclusively to `return 301 https://$host$request_uri;` (plus ACME challenge if needed).",
    ),
    "NGX-018": NginxRule(
        "NGX-018",
        "Off-By-Slash Nginx alias Path Traversal Risk",
        Severity.MEDIUM,
        "Exposure",
        "A `location /dir` without trailing slash paired with `alias /path/dir/;` permits `../` parent directory traversal.",
        "Match trailing slashes strictly on both `location /dir/` and `alias /path/dir/;`.",
    ),
    "NGX-019": NginxRule(
        "NGX-019",
        "Unsafe Reverse-Proxy Header Forwarding or HTTP/1.0 Smuggling Hygiene",
        Severity.MEDIUM,
        "Reverse-Proxy",
        "proxy_pass lacks `proxy_http_version 1.1` / `X-Forwarded-Proto` or forwards raw untrusted `$http_host`.",
        "Use `proxy_http_version 1.1;`, `proxy_set_header Connection \"\";`, `proxy_set_header Host $host;`, and `proxy_set_header X-Forwarded-Proto $scheme;`.",
    ),
    "NGX-020": NginxRule(
        "NGX-020",
        "TLS Session Ticket Forward-Secrecy Risk or Missing Session Cache",
        Severity.LOW,
        "TLS",
        "HTTPS server omits `ssl_session_tickets off;` or `ssl_session_cache shared:...`.",
        "Set `ssl_session_tickets off;` and `ssl_session_cache shared:TLS:10m;`.",
    ),
}


@dataclass
class NginxFinding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    scope: str
    line: int
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "scope": self.scope,
            "line": self.line,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class NginxAuditReport:
    target: str
    passed: bool
    score: int
    grade: str
    fail_on: Severity
    min_score: int
    server_count: int
    location_count: int
    findings: list[NginxFinding]

    def to_dict(self) -> dict[str, Any]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "target": self.target,
            "passed": self.passed,
            "score": self.score,
            "grade": self.grade,
            "fail_on": self.fail_on.value,
            "min_score": self.min_score,
            "severity_counts": counts,
            "server_count": self.server_count,
            "location_count": self.location_count,
            "findings": [f.to_dict() for f in self.findings],
        }


def compute_score_and_grade(findings: list[NginxFinding]) -> tuple[int, str]:
    deduction = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    score = max(0, 100 - deduction)
    if any(f.severity == Severity.CRITICAL for f in findings) and score > 59:
        score = 59
    if score >= 97 and not findings:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _parse_size_bytes(raw: str) -> int | None:
    m = re.fullmatch(r"(\d+)\s*([kmgKMG])?", raw.strip())
    if not m:
        return None
    val = int(m.group(1))
    unit = (m.group(2) or "").lower()
    mult = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[unit]
    return val * mult


def _extract_add_headers(block: NginxDirective) -> dict[str, tuple[str, bool, int]]:
    """Return {header_name_lower: (value, has_always, line)} declared directly in `block`."""
    hdrs: dict[str, tuple[str, bool, int]] = {}
    for d in block.find_all("add_header"):
        if len(d.args) < 2:
            continue
        hname = d.args[0].strip().lower()
        hval = d.args[1].strip()
        has_always = any(a.lower() == "always" for a in d.args[2:])
        hdrs[hname] = (hval, has_always, d.line)
    return hdrs


def _effective_headers(
    parent_hdrs: dict[str, tuple[str, bool, int]],
    block: NginxDirective,
) -> tuple[dict[str, tuple[str, bool, int]], bool]:
    """Model Nginx `add_header` inheritance: child declarations replace ALL parent headers."""
    own = _extract_add_headers(block)
    if own:
        return own, True
    return dict(parent_hdrs), False


def _is_https_server(server: NginxDirective) -> bool:
    for d in server.find_all("listen"):
        joined = " ".join(a.lower() for a in d.args)
        if "ssl" in d.args or "443" in joined:
            return True
    if server.find_all("ssl_certificate"):
        return True
    return False


def _is_http_redirect_only(server: NginxDirective) -> bool:
    for d in server.find_all("return"):
        if len(d.args) >= 2 and d.args[0] in ("301", "308") and "https://" in d.args[1].lower():
            return True
    for loc in server.find_all("location"):
        loc_path = " ".join(loc.args)
        if loc_path == "/":
            for d in loc.find_all("return"):
                if len(d.args) >= 2 and d.args[0] in ("301", "308") and "https://" in d.args[1].lower():
                    return True
    return False


def _has_dotfile_deny(server: NginxDirective) -> bool:
    for loc in server.find_all("location"):
        pat = " ".join(loc.args)
        if ("\\." in pat or ".git" in pat or ".env" in pat):
            has_deny = any(d.name == "deny" and "all" in d.args for d in loc.children)
            has_ret = any(d.name == "return" and d.args and d.args[0] in ("403", "404", "444") for d in loc.children)
            if has_deny or has_ret:
                return True
    return False


class NginxHardeningAuditor:
    """Deterministic zero-dependency Nginx reverse-proxy & TLS hardening auditor."""

    def __init__(
        self,
        *,
        fail_on: Severity = Severity.HIGH,
        min_score: int = 80,
    ) -> None:
        self.fail_on = fail_on
        self.min_score = min_score

    def _add(
        self,
        findings: list[NginxFinding],
        rule_id: str,
        scope: str,
        line: int,
        message: str,
    ) -> None:
        rule = NGINX_RULES[rule_id]
        findings.append(
            NginxFinding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                category=rule.category,
                scope=scope,
                line=line,
                message=message,
                remediation=rule.remediation,
            )
        )

    def _effective_directive(
        self, name: str, *scopes: NginxDirective
    ) -> NginxDirective | None:
        """Return the innermost directive occurrence across outer -> inner scopes."""
        found: NginxDirective | None = None
        for sc in scopes:
            d = sc.find_last(name)
            if d is not None:
                found = d
        return found

    def audit_text(self, config_text: str, *, target: str = "<memory>") -> NginxAuditReport:
        root = parse_nginx(config_text)
        findings: list[NginxFinding] = []

        http_blocks = root.find_all("http")
        # Support auditing standalone server snippets (without outer http { }) as well
        containers = http_blocks if http_blocks else [root]

        server_count = 0
        location_count = 0

        for container in containers:
            scope_label = "http" if container.name == "http" else "root"

            # NGX-009: server_tokens off
            st = container.find_last("server_tokens")
            if not (st and st.args and st.args[0].lower() == "off"):
                # Allow setting inside every server block if not in http
                servers_in_c = container.find_all("server")
                if not servers_in_c or not all(
                    (s.find_last("server_tokens") and s.find_last("server_tokens").args[:1] == ["off"])  # type: ignore[union-attr]
                    for s in servers_in_c
                ):
                    self._add(
                        findings,
                        "NGX-009",
                        scope_label,
                        container.line,
                        "server_tokens is not explicitly set to 'off'; Nginx version banner will be exposed.",
                    )

            # NGX-013: client_max_body_size
            cmbs = container.find_last("client_max_body_size")
            if cmbs is None:
                self._add(
                    findings,
                    "NGX-013",
                    scope_label,
                    container.line,
                    "Missing explicit client_max_body_size cap in http/root scope.",
                )
            elif cmbs.args:
                bsize = _parse_size_bytes(cmbs.args[0])
                if bsize is None or bsize == 0 or bsize > 50 * 1024 * 1024:
                    self._add(
                        findings,
                        "NGX-013",
                        scope_label,
                        cmbs.line,
                        f"client_max_body_size is set to {cmbs.args[0]!r} (unlimited or > 50m).",
                    )

            # NGX-014: Slowloris timeouts
            required_timeouts = (
                "client_body_timeout",
                "client_header_timeout",
                "keepalive_timeout",
                "send_timeout",
            )
            missing_timeouts = [t for t in required_timeouts if container.find_last(t) is None]
            if missing_timeouts:
                self._add(
                    findings,
                    "NGX-014",
                    scope_label,
                    container.line,
                    f"Missing Slowloris timeout directive(s): {', '.join(missing_timeouts)}.",
                )

            # NGX-012: limit_req_zone check at http level
            has_limit_zone = bool(container.find_all("limit_req_zone"))
            any_limit_req = bool(container.find_all("limit_req"))

            http_hdrs = _extract_add_headers(container)
            # Check `always` on http-level security headers
            for hname, (_, has_always, hline) in http_hdrs.items():
                if hname in SECURITY_HEADER_NAMES and not has_always:
                    self._add(
                        findings,
                        "NGX-008",
                        scope_label,
                        hline,
                        f"Security header add_header {hname!r} omits the 'always' parameter (dropped on 4xx/5xx).",
                    )

            # Check autoindex at http level
            ai_http = container.find_last("autoindex")
            if ai_http and ai_http.args and ai_http.args[0].lower() == "on":
                self._add(findings, "NGX-015", scope_label, ai_http.line, "autoindex on enabled at http scope.")

            servers = container.find_all("server")
            for s_idx, srv in enumerate(servers):
                server_count += 1
                sname_d = srv.find_last("server_name")
                sname = " ".join(sname_d.args) if sname_d else f"server#{s_idx}"
                srv_scope = f"server({sname})"

                is_https = _is_https_server(srv)
                is_redirect = _is_http_redirect_only(srv)

                if srv.find_all("limit_req"):
                    any_limit_req = True

                # NGX-015: autoindex on in server
                ai_srv = srv.find_last("autoindex")
                if ai_srv and ai_srv.args and ai_srv.args[0].lower() == "on":
                    self._add(findings, "NGX-015", srv_scope, ai_srv.line, "autoindex on enabled in server block.")

                # NGX-017: Unencrypted HTTP server not redirecting to HTTPS
                if not is_https and not is_redirect:
                    self._add(
                        findings,
                        "NGX-017",
                        srv_scope,
                        srv.line,
                        "Non-TLS server block serves traffic directly without a 301/308 HTTPS redirect.",
                    )

                # Skip TLS/app header checks for pure HTTP->HTTPS redirect stub servers
                if is_redirect and not is_https:
                    continue

                # NGX-016: Hidden dotfile deny rule
                if not _has_dotfile_deny(srv):
                    self._add(
                        findings,
                        "NGX-016",
                        srv_scope,
                        srv.line,
                        "Server block lacks a deny/404 location rule protecting hidden files (.git, .env, .htaccess).",
                    )

                # Effective headers at server scope
                srv_hdrs, srv_overrode = _effective_headers(http_hdrs, srv)
                if srv_overrode and http_hdrs:
                    dropped = sorted(set(http_hdrs.keys()) & SECURITY_HEADER_NAMES - set(srv_hdrs.keys()))
                    if dropped:
                        self._add(
                            findings,
                            "NGX-008",
                            srv_scope,
                            srv.line,
                            f"server block add_header shadows and drops inherited http security header(s): {', '.join(dropped)}.",
                        )
                for hname, (_, has_always, hline) in _extract_add_headers(srv).items():
                    if hname in SECURITY_HEADER_NAMES and not has_always:
                        self._add(
                            findings,
                            "NGX-008",
                            srv_scope,
                            hline,
                            f"Security header add_header {hname!r} omits 'always' (dropped on 4xx/5xx error responses).",
                        )

                if is_https:
                    # NGX-001 / NGX-002: ssl_protocols
                    sp = self._effective_directive("ssl_protocols", container, srv)
                    if sp is None or not sp.args:
                        self._add(
                            findings,
                            "NGX-002",
                            srv_scope,
                            srv.line,
                            "HTTPS server lacks explicit ssl_protocols directive.",
                        )
                        uses_tls12 = True
                    else:
                        bad_p = [a for a in sp.args if a.lower() in DEPRECATED_SSL_PROTOCOLS]
                        if bad_p:
                            self._add(
                                findings,
                                "NGX-001",
                                srv_scope,
                                sp.line,
                                f"Deprecated protocol(s) enabled in ssl_protocols: {', '.join(bad_p)}.",
                            )
                        uses_tls12 = any(a.lower() == "tlsv1.2" for a in sp.args)

                    # NGX-003: ssl_ciphers
                    sc = self._effective_directive("ssl_ciphers", container, srv)
                    if sc is None or not sc.args:
                        if uses_tls12:
                            self._add(
                                findings,
                                "NGX-003",
                                srv_scope,
                                srv.line,
                                "TLSv1.2 enabled without explicit AEAD ssl_ciphers restriction.",
                            )
                    else:
                        cipher_str = ":".join(sc.args)
                        tokens_c = [t.strip() for t in cipher_str.split(":") if t.strip()]
                        bad_c: list[str] = []
                        for tok in tokens_c:
                            if tok.startswith("!"):
                                continue
                            tu = tok.upper()
                            if any(w in tu for w in WEAK_CIPHER_SUBSTRINGS) or (
                                "CBC" in tu and tu.endswith("SHA")
                            ):
                                bad_c.append(tok)
                        if bad_c:
                            self._add(
                                findings,
                                "NGX-003",
                                srv_scope,
                                sc.line,
                                f"Weak ssl_ciphers token(s) detected: {', '.join(bad_c)}.",
                            )

                    # NGX-004: OCSP stapling
                    stap = self._effective_directive("ssl_stapling", container, srv)
                    stap_v = self._effective_directive("ssl_stapling_verify", container, srv)
                    if not (
                        stap
                        and stap.args[:1] == ["on"]
                        and stap_v
                        and stap_v.args[:1] == ["on"]
                    ):
                        self._add(
                            findings,
                            "NGX-004",
                            srv_scope,
                            srv.line,
                            "HTTPS server missing ssl_stapling on and ssl_stapling_verify on.",
                        )

                    # NGX-005: HSTS
                    hsts_entry = srv_hdrs.get("strict-transport-security")
                    if not hsts_entry:
                        self._add(
                            findings,
                            "NGX-005",
                            srv_scope,
                            srv.line,
                            "HTTPS server missing Strict-Transport-Security (HSTS) header.",
                        )
                    else:
                        m_age = re.search(r"max-age\s*=\s*(\d+)", hsts_entry[0], re.IGNORECASE)
                        if not m_age or int(m_age.group(1)) < 31_536_000:
                            self._add(
                                findings,
                                "NGX-005",
                                srv_scope,
                                hsts_entry[2],
                                f"HSTS max-age is missing or below 31536000s: {hsts_entry[0]!r}.",
                            )

                    # NGX-020: ssl_session_tickets off & ssl_session_cache
                    tickets = self._effective_directive("ssl_session_tickets", container, srv)
                    scache = self._effective_directive("ssl_session_cache", container, srv)
                    if not (tickets and tickets.args[:1] == ["off"] and scache and scache.args):
                        self._add(
                            findings,
                            "NGX-020",
                            srv_scope,
                            srv.line,
                            "HTTPS server missing ssl_session_tickets off or ssl_session_cache.",
                        )

                # NGX-006: X-Content-Type-Options: nosniff
                xcto = srv_hdrs.get("x-content-type-options")
                if not xcto or xcto[0].strip().lower() != "nosniff":
                    self._add(
                        findings,
                        "NGX-006",
                        srv_scope,
                        srv.line,
                        "Missing X-Content-Type-Options: nosniff header.",
                    )

                # NGX-007: Clickjacking defense
                xfo = srv_hdrs.get("x-frame-options")
                csp = srv_hdrs.get("content-security-policy")
                has_fa = bool(csp and "frame-ancestors" in csp[0].lower())
                if not xfo and not has_fa:
                    self._add(
                        findings,
                        "NGX-007",
                        srv_scope,
                        srv.line,
                        "Missing both X-Frame-Options and CSP frame-ancestors clickjacking protection.",
                    )

                # Inspect locations inside server
                for loc in srv.find_all("location"):
                    location_count += 1
                    loc_label = f"{srv_scope} location({' '.join(loc.args)})"

                    if loc.find_all("limit_req"):
                        any_limit_req = True

                    # NGX-015: autoindex on in location
                    ai_loc = loc.find_last("autoindex")
                    if ai_loc and ai_loc.args and ai_loc.args[0].lower() == "on":
                        self._add(findings, "NGX-015", loc_label, ai_loc.line, "autoindex on enabled in location block.")

                    # NGX-008: add_header shadowing trap in location
                    loc_hdrs, loc_overrode = _effective_headers(srv_hdrs, loc)
                    if loc_overrode and srv_hdrs:
                        dropped = sorted(set(srv_hdrs.keys()) & SECURITY_HEADER_NAMES - set(loc_hdrs.keys()))
                        if dropped:
                            self._add(
                                findings,
                                "NGX-008",
                                loc_label,
                                loc.line,
                                f"location add_header shadows and silently drops parent security header(s): {', '.join(dropped)}.",
                            )
                    for hname, (_, has_always, hline) in _extract_add_headers(loc).items():
                        if hname in SECURITY_HEADER_NAMES and not has_always:
                            self._add(
                                findings,
                                "NGX-008",
                                loc_label,
                                hline,
                                f"location add_header {hname!r} omits 'always' parameter.",
                            )

                    # NGX-018: Off-by-slash alias path traversal
                    alias_d = loc.find_last("alias")
                    if alias_d and alias_d.args and loc.args:
                        loc_uri = loc.args[-1]
                        is_regex_loc = loc.args[0] in ("~", "~*")
                        alias_target = alias_d.args[0]
                        if (
                            not is_regex_loc
                            and loc_uri.startswith("/")
                            and not loc_uri.endswith("/")
                            and alias_target.endswith("/")
                        ):
                            self._add(
                                findings,
                                "NGX-018",
                                loc_label,
                                alias_d.line,
                                f"Off-by-slash alias traversal: location {loc_uri!r} lacks trailing '/' while alias {alias_target!r} ends with '/'.",
                            )

                    # Reverse-proxy rules (NGX-010, NGX-011, NGX-019)
                    pp = loc.find_last("proxy_pass")
                    if pp and pp.args:
                        target_url = pp.args[0]
                        # NGX-011: SSRF via user-controlled variable in proxy_pass
                        if re.search(
                            r"\$(arg_|http_|cookie_|query_string|request_uri|args\b)", target_url
                        ) or re.match(r"^https?://\$", target_url, re.IGNORECASE):
                            self._add(
                                findings,
                                "NGX-011",
                                loc_label,
                                pp.line,
                                f"proxy_pass interpolates dynamic/untrusted variable ({target_url!r}), risking SSRF/open proxy.",
                            )

                        # NGX-010: Upstream HTTPS verification
                        if target_url.lower().startswith("https://"):
                            psv = self._effective_directive("proxy_ssl_verify", container, srv, loc)
                            pstc = self._effective_directive(
                                "proxy_ssl_trusted_certificate", container, srv, loc
                            )
                            if not (psv and psv.args[:1] == ["on"] and pstc and pstc.args):
                                self._add(
                                    findings,
                                    "NGX-010",
                                    loc_label,
                                    pp.line,
                                    f"Upstream HTTPS proxy_pass ({target_url}) lacks proxy_ssl_verify on and proxy_ssl_trusted_certificate.",
                                )

                        # NGX-019: Proxy header forwarding & HTTP/1.1 hygiene
                        pver = self._effective_directive("proxy_http_version", container, srv, loc)
                        psh_all = (
                            container.find_all("proxy_set_header")
                            + srv.find_all("proxy_set_header")
                            + loc.find_all("proxy_set_header")
                        )
                        psh_map = {d.args[0].lower(): d.args[1] for d in psh_all if len(d.args) >= 2}
                        issues_19: list[str] = []
                        if not (pver and pver.args[:1] == ["1.1"]):
                            issues_19.append("missing proxy_http_version 1.1")
                        if "x-forwarded-proto" not in psh_map:
                            issues_19.append("missing proxy_set_header X-Forwarded-Proto")
                        if psh_map.get("host", "").strip() == "$http_host":
                            issues_19.append("Host header forwards untrusted $http_host instead of $host")
                        if issues_19:
                            self._add(
                                findings,
                                "NGX-019",
                                loc_label,
                                pp.line,
                                "Reverse-proxy hygiene issue: " + "; ".join(issues_19) + ".",
                            )

            # NGX-012: Rate limiting overall check
            if not (has_limit_zone and any_limit_req):
                self._add(
                    findings,
                    "NGX-012",
                    scope_label,
                    container.line,
                    "Missing limit_req_zone (http) and/or limit_req (server/location) request rate limiting.",
                )

        score, grade = compute_score_and_grade(findings)
        fail_rank = SEVERITY_RANK[self.fail_on]
        blocking = any(SEVERITY_RANK[f.severity] >= fail_rank for f in findings)
        passed = (not blocking) and (score >= self.min_score)

        return NginxAuditReport(
            target=target,
            passed=passed,
            score=score,
            grade=grade,
            fail_on=self.fail_on,
            min_score=self.min_score,
            server_count=server_count,
            location_count=location_count,
            findings=findings,
        )

    def audit_file(self, path: str | Path) -> NginxAuditReport:
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise NginxParseError(f"Unable to read Nginx config {p}: {exc}") from exc
        return self.audit_text(text, target=str(p))


def generate_hardened_nginx_config(
    server_name: str = "app.example.com",
    upstream_url: str = "https://backend_tls",
) -> str:
    """Generate a Grade A+ TLS 1.3 + Reverse Proxy hardened Nginx configuration."""
    return f"""# Grade A+ Hardened Nginx TLS 1.3 + Reverse Proxy Baseline
# Generated by {TOOL_NAME} v{TOOL_VERSION}

events {{
    worker_connections 2048;
}}

http {{
    server_tokens off;
    client_max_body_size 10m;
    client_body_timeout 10s;
    client_header_timeout 10s;
    keepalive_timeout 15s;
    send_timeout 10s;

    limit_req_zone $binary_remote_addr zone=edge_api:10m rate=20r/s;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;
    ssl_prefer_server_ciphers off;
    ssl_session_tickets off;
    ssl_session_cache shared:TLS:10m;
    ssl_session_timeout 1d;

    upstream backend_tls {{
        server 10.20.0.10:8443 max_fails=3 fail_timeout=15s;
        keepalive 32;
    }}

    server {{
        listen 80;
        listen [::]:80;
        server_name {server_name};
        return 301 https://$host$request_uri;
    }}

    server {{
        listen 443 ssl http2;
        listen [::]:443 ssl http2;
        server_name {server_name};

        ssl_certificate /etc/nginx/certs/{server_name}/fullchain.pem;
        ssl_certificate_key /etc/nginx/certs/{server_name}/privkey.pem;
        ssl_trusted_certificate /etc/nginx/certs/{server_name}/chain.pem;
        ssl_stapling on;
        ssl_stapling_verify on;

        add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;
        add_header Content-Security-Policy "default-src 'none'; frame-ancestors 'none'; base-uri 'none'" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;

        location ~ /\\.(?!well-known) {{
            deny all;
            return 404;
        }}

        location / {{
            limit_req zone=edge_api burst=40 nodelay;
            proxy_pass {upstream_url};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 2;
            proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
            proxy_ssl_server_name on;
        }}
    }}
}}
"""


# ---------------------------------------------------------------------------
# Report Formatters (JSON, Markdown, SARIF 2.1.0)
# ---------------------------------------------------------------------------


def format_json_report(report: NginxAuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_markdown_report(report: NginxAuditReport) -> str:
    lines: list[str] = [
        f"# {TOOL_NAME} Nginx Hardening Audit Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Score / Grade:** `{report.score}/100` (**Grade {report.grade}**)",
        f"- **Policy Gate (`fail-on={report.fail_on.value}`, `min-score={report.min_score}`):** {'PASS' if report.passed else 'FAIL'}",
        f"- **Blocks Inspected:** `{report.server_count}` server(s), `{report.location_count}` location(s)",
        "",
        "## Security Findings",
        "",
    ]
    if not report.findings:
        lines.append("No Nginx TLS, header inheritance, or reverse-proxy violations detected.")
    else:
        lines.extend(
            [
                "| Rule | Severity | Line | Scope | Finding | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| `{f.rule_id}` | **{f.severity.value}** | `{f.line}` | `{f.scope}` | {f.message} | {f.remediation} |"
            )
    return "\n".join(lines)


def format_sarif_report(report: NginxAuditReport) -> str:
    rules_meta = []
    for rid, rule in NGINX_RULES.items():
        rules_meta.append(
            {
                "id": rid,
                "name": rule.title.replace(" ", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": SEVERITY_SARIF_LEVEL[rule.severity]},
                "properties": {
                    "tags": ["security", "nginx", rule.category.lower()],
                    "security-severity": SEVERITY_CVSS_HINT[rule.severity],
                },
            }
        )

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_SARIF_LEVEL[f.severity],
                "message": {"text": f"[{f.scope}] {f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-dependency Nginx Configuration Lexer, Block AST Parser & Hardening Auditor."
    )
    p.add_argument("target", nargs="?", help="Path to nginx.conf file.")
    p.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default="HIGH",
        help="Minimum severity that causes exit code 1 (default: HIGH).",
    )
    p.add_argument("--min-score", type=int, default=80, help="Minimum score (0-100) to pass.")
    p.add_argument(
        "--format",
        choices=["markdown", "json", "sarif"],
        default="markdown",
        help="Output report format.",
    )
    p.add_argument("--output", help="Write report to file instead of stdout.")
    p.add_argument(
        "--generate-template",
        metavar="SERVER_NAME",
        help="Output a Grade A+ hardened Nginx TLS 1.3 + reverse-proxy config for SERVER_NAME and exit 0.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.generate_template:
        tpl = generate_hardened_nginx_config(server_name=args.generate_template)
        if args.output:
            Path(args.output).write_text(tpl, encoding="utf-8")
        else:
            print(tpl, end="")
        return 0

    if not args.target:
        print("ERROR: Provide an nginx.conf file path or --generate-template SERVER_NAME.", file=sys.stderr)
        return 2

    auditor = NginxHardeningAuditor(fail_on=Severity[args.fail_on], min_score=args.min_score)
    try:
        report = auditor.audit_file(args.target)
    except NginxParseError as exc:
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
