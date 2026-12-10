#!/usr/bin/env python3
"""
tls13_proxy_auditor.py — Zero-Dependency Reverse Proxy & TLS 1.3 Hardening Auditor
Companion Engine to Laabe Studio `tool_79` (Reverse Proxy & TLS 1.3 Hardening)
Book114: Reverse Proxy, TLS 1.3, SRI & Edge Hardening Handbook

Pure Python 3.11+ standard library implementation:
- Comment- and quote-aware AST parsers for Nginx (`nginx.conf`) and Caddy (`Caddyfile`)
- 20 deterministic edge security rules (`EDGE-001` through `EDGE-020`)
- Supports TLS 1.3 strict verification, AEAD suites, 0-RTT anti-replay, OCSP stapling,
  HSTS Preload validation, proxy header canonicalization, request smuggling defense,
  upstream TLS verification, and mutual TLS (mTLS) governance.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import re
from pathlib import Path
from typing import Iterable, Sequence

# ---------------------------------------------------------------------------
# Rule Catalog (`EDGE-001` – `EDGE-020`)
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

EDGE_RULES: dict[str, dict[str, str]] = {
    "EDGE-001": {
        "title": "Legacy SSL/TLS Protocol Enabled",
        "severity": "CRITICAL",
        "category": "tls-protocol",
        "cwe": "CWE-327",
        "remediation": "Disable SSLv2, SSLv3, TLSv1.0, and TLSv1.1 immediately; restrict ssl_protocols / protocols to TLSv1.3.",
    },
    "EDGE-002": {
        "title": "TLS 1.3 Missing or TLS 1.2 Downgrade Surface Permitted",
        "severity": "HIGH",
        "category": "tls-protocol",
        "cwe": "CWE-757",
        "remediation": "Enable TLSv1.3 and enforce TLSv1.3-only mode where legacy client compatibility is not required.",
    },
    "EDGE-003": {
        "title": "Weak or Broken Cipher Suite Configured",
        "severity": "CRITICAL",
        "category": "tls-cipher",
        "cwe": "CWE-327",
        "remediation": "Remove RC4, 3DES, DES, MD5, NULL, EXPORT, CBC, SHA1, and static RSA key-exchange cipher suites.",
    },
    "EDGE-004": {
        "title": "Missing Recommended TLS 1.3 AEAD Cipher Suites",
        "severity": "HIGH",
        "category": "tls-cipher",
        "cwe": "CWE-326",
        "remediation": "Explicitly enable TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256 for TLS 1.3 AEAD protection.",
    },
    "EDGE-005": {
        "title": "Weak Key-Exchange Group or ECDHE Curve Configuration",
        "severity": "HIGH",
        "category": "tls-kex",
        "cwe": "CWE-326",
        "remediation": "Configure modern curves including X25519 (and X25519MLKEM768 where supported) and avoid curves under 256 bits.",
    },
    "EDGE-006": {
        "title": "TLS 1.3 0-RTT Early Data Enabled Without Anti-Replay Guard",
        "severity": "HIGH",
        "category": "tls-0rtt",
        "cwe": "CWE-294",
        "remediation": "Disable ssl_early_data or forward 'Early-Data $ssl_early_data' and reject non-idempotent requests with HTTP 425.",
    },
    "EDGE-007": {
        "title": "TLS Session Tickets Enabled Without Key Rotation",
        "severity": "MEDIUM",
        "category": "tls-pfs",
        "cwe": "CWE-324",
        "remediation": "Set 'ssl_session_tickets off;' or rotate dedicated ssl_session_ticket_key files on an automated schedule.",
    },
    "EDGE-008": {
        "title": "OCSP Stapling Missing or Incomplete",
        "severity": "MEDIUM",
        "category": "tls-revocation",
        "cwe": "CWE-299",
        "remediation": "Enable ssl_stapling on, ssl_stapling_verify on, ssl_trusted_certificate, and an explicit DNS resolver (or keep Caddy OCSP stapling enabled).",
    },
    "EDGE-009": {
        "title": "HSTS Preload Header Missing or Non-Compliant",
        "severity": "HIGH",
        "category": "transport-policy",
        "cwe": "CWE-319",
        "remediation": "Emit 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload' with the Nginx 'always' modifier.",
    },
    "EDGE-010": {
        "title": "Server Version Fingerprint Disclosure",
        "severity": "MEDIUM",
        "category": "info-leak",
        "cwe": "CWE-200",
        "remediation": "Set 'server_tokens off;' in Nginx and strip the 'Server' response header ('-Server') in Caddy.",
    },
    "EDGE-011": {
        "title": "Plaintext HTTP Listener Serves Traffic Without HTTPS Redirect",
        "severity": "CRITICAL",
        "category": "transport-policy",
        "cwe": "CWE-319",
        "remediation": "Redirect all port 80 listeners to https://$host$request_uri with HTTP 301/308 and keep Caddy auto_https enabled.",
    },
    "EDGE-012": {
        "title": "Proxy Client IP Header Spoofing Risk (X-Forwarded-For / X-Real-IP)",
        "severity": "HIGH",
        "category": "proxy-headers",
        "cwe": "CWE-290",
        "remediation": "Set X-Real-IP to $remote_addr, compute X-Forwarded-For via $proxy_add_x_forwarded_for with trusted_proxies / set_real_ip_from.",
    },
    "EDGE-013": {
        "title": "Host Header Injection or Untrusted Forwarded Host Forwarding",
        "severity": "HIGH",
        "category": "proxy-headers",
        "cwe": "CWE-644",
        "remediation": "Reject unknown Host values with a default catch-all 444 server and avoid forwarding raw untrusted $http_host or X-Forwarded-Host.",
    },
    "EDGE-014": {
        "title": "HTTP Request Smuggling or Hop-by-Hop Desynchronization Risk",
        "severity": "CRITICAL",
        "category": "request-smuggling",
        "cwe": "CWE-444",
        "remediation": "Enforce proxy_http_version 1.1, clear 'Connection \"\"', keep ignore_invalid_headers on, underscores_in_headers off, and merge_slashes on.",
    },
    "EDGE-015": {
        "title": "Unbounded Request Body or Missing Slowloris Timeout Limits",
        "severity": "MEDIUM",
        "category": "dos-resilience",
        "cwe": "CWE-400",
        "remediation": "Bound client_max_body_size (<= 50m), client_header_timeout, client_body_timeout, and header buffers against slow-read/body floods.",
    },
    "EDGE-016": {
        "title": "Plaintext HTTP Upstream Connection to Remote Origin",
        "severity": "HIGH",
        "category": "upstream-tls",
        "cwe": "CWE-319",
        "remediation": "Use https:// for remote upstream proxy_pass / reverse_proxy hops instead of unencrypted http:// over shared networks.",
    },
    "EDGE-017": {
        "title": "Upstream TLS Certificate Verification Disabled",
        "severity": "CRITICAL",
        "category": "upstream-tls",
        "cwe": "CWE-295",
        "remediation": "Set proxy_ssl_verify on, proxy_ssl_server_name on, and proxy_ssl_trusted_certificate; never use Caddy tls_insecure_skip_verify.",
    },
    "EDGE-018": {
        "title": "Mutual TLS (mTLS) Misconfiguration or Missing Trust Anchor",
        "severity": "HIGH",
        "category": "mtls",
        "cwe": "CWE-295",
        "remediation": "Avoid ssl_verify_client optional_no_ca; pair client verification with an explicit CA bundle and configure upstream mTLS credentials on sensitive backends.",
    },
    "EDGE-019": {
        "title": "Missing Edge Security Headers or Nginx add_header Inheritance Drop",
        "severity": "MEDIUM",
        "category": "security-headers",
        "cwe": "CWE-693",
        "remediation": "Set X-Content-Type-Options: nosniff, Referrer-Policy, and Permissions-Policy at every location block that defines add_header.",
    },
    "EDGE-020": {
        "title": "Missing Rate Limiting, HTTPoxy Sanitization, or Alias Traversal Hazard",
        "severity": "MEDIUM",
        "category": "edge-defense",
        "cwe": "CWE-770",
        "remediation": "Strip the Proxy header (HTTPoxy), configure limit_req/limit_conn, and ensure Nginx location/alias trailing slashes match.",
    },
}

LEGACY_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "tls1.0", "tls1.1"}
WEAK_CIPHER_TOKENS = (
    "rc4",
    "3des",
    "des-cbc",
    "des_",
    "md5",
    "null",
    "anull",
    "enull",
    "export",
    "exp-",
    "cbc",
    "idea",
    "seed",
    "camellia128-sha",
    "sha1",
)
STATIC_RSA_CIPHER_RE = re.compile(
    r"(^|[:_,\s])(tls_rsa_|rsa_with_|aes128-sha$|aes256-sha$|aes128-sha256$|aes256-sha256$|aes128-gcm-sha256$|aes256-gcm-sha384$)",
    re.IGNORECASE,
)
RECOMMENDED_TLS13_AEAD = {
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
}
WEAK_CURVES = {"secp192r1", "secp224r1", "prime192v1", "sect163k1", "sect233k1"}
STRONG_CURVES = {"x25519", "x25519mlkem768", "x25519kyber768draft00", "secp384r1", "p384", "x448"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]", "unix"}


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EdgeFinding:
    rule_id: str
    severity: str
    category: str
    message: str
    file_path: str
    line: int
    directive: str
    remediation: str
    cwe: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class DirectiveNode:
    name: str
    args: list[str]
    line: int
    children: list["DirectiveNode"] = field(default_factory=list)
    context: str = ""

    def find_all(self, name: str) -> list["DirectiveNode"]:
        target = name.lower()
        out: list[DirectiveNode] = []
        if self.name.lower() == target:
            out.append(self)
        for ch in self.children:
            out.extend(ch.find_all(target))
        return out

    def direct_children(self, name: str) -> list["DirectiveNode"]:
        target = name.lower()
        return [c for c in self.children if c.name.lower() == target]


# ---------------------------------------------------------------------------
# Pure-Python Nginx Configuration AST Parser
# ---------------------------------------------------------------------------


class NginxConfigParser:
    """Tokenizer and recursive-descent block parser for Nginx configurations."""

    def tokenize(self, text: str) -> list[tuple[str, str, int]]:
        tokens: list[tuple[str, str, int]] = []
        i = 0
        n = len(text)
        line = 1

        while i < n:
            ch = text[i]
            if ch == "\n":
                line += 1
                i += 1
                continue
            if ch in " \t\r":
                i += 1
                continue
            if ch == "#":
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if ch in "{};":
                tokens.append((ch, ch, line))
                i += 1
                continue
            if ch in ("'", '"'):
                quote = ch
                start_line = line
                i += 1
                buf: list[str] = []
                while i < n and text[i] != quote:
                    if text[i] == "\\" and i + 1 < n:
                        i += 1
                        buf.append(text[i])
                    else:
                        if text[i] == "\n":
                            line += 1
                        buf.append(text[i])
                    i += 1
                if i < n and text[i] == quote:
                    i += 1
                tokens.append(("STR", "".join(buf), start_line))
                continue

            start_line = line
            buf = []
            while i < n and text[i] not in " \t\r\n{};#":
                if text[i] == "\\" and i + 1 < n:
                    i += 1
                    buf.append(text[i])
                else:
                    buf.append(text[i])
                i += 1
            tokens.append(("WORD", "".join(buf), start_line))

        return tokens

    def parse(self, text: str) -> DirectiveNode:
        tokens = self.tokenize(text)
        root = DirectiveNode(name="__root__", args=[], line=1, context="root")
        pos = 0
        n = len(tokens)

        def parse_block(parent_ctx: str) -> list[DirectiveNode]:
            nonlocal pos
            nodes: list[DirectiveNode] = []
            while pos < n:
                tok_type, tok_val, tok_line = tokens[pos]
                if tok_type == "}":
                    pos += 1
                    break
                if tok_type == ";":
                    pos += 1
                    continue

                parts: list[str] = []
                start_line = tok_line
                while pos < n and tokens[pos][0] not in (";", "{", "}"):
                    parts.append(tokens[pos][1])
                    pos += 1

                if not parts:
                    if pos < n and tokens[pos][0] == "{":
                        pos += 1
                        parse_block(parent_ctx)
                    continue

                d_name = parts[0]
                d_args = parts[1:]
                ctx = f"{parent_ctx} > {d_name}" if parent_ctx else d_name

                if pos < n and tokens[pos][0] == "{":
                    pos += 1
                    children = parse_block(ctx)
                    nodes.append(DirectiveNode(d_name, d_args, start_line, children, ctx))
                else:
                    if pos < n and tokens[pos][0] == ";":
                        pos += 1
                    nodes.append(DirectiveNode(d_name, d_args, start_line, [], ctx))
            return nodes

        root.children = parse_block("")
        return root


# ---------------------------------------------------------------------------
# Pure-Python Caddyfile AST Parser
# ---------------------------------------------------------------------------


class CaddyfileParser:
    """Line-oriented block parser for Caddyfile v2 syntax."""

    def _split_line_tokens(self, raw_line: str) -> list[str]:
        tokens: list[str] = []
        i = 0
        n = len(raw_line)
        while i < n:
            ch = raw_line[i]
            if ch in " \t\r":
                i += 1
                continue
            if ch == "#":
                break
            if ch == "{":
                # Standalone block opener only when at end-of-line or followed by whitespace/comment
                if i + 1 == n or raw_line[i + 1] in " \t\r#":
                    tokens.append("{")
                    i += 1
                    continue
                # Otherwise it's a Caddy placeholder like {remote_host} or {http.request.header.X-Forwarded-For}
                buf = [ch]
                i += 1
                while i < n and raw_line[i] not in " \t\r#":
                    buf.append(raw_line[i])
                    if raw_line[i] == "}":
                        i += 1
                        break
                    i += 1
                tokens.append("".join(buf))
                continue
            if ch == "}":
                tokens.append("}")
                i += 1
                continue
            if ch in ('"', "`"):
                quote = ch
                i += 1
                buf: list[str] = []
                while i < n and raw_line[i] != quote:
                    if quote == '"' and raw_line[i] == "\\" and i + 1 < n:
                        i += 1
                        buf.append(raw_line[i])
                    else:
                        buf.append(raw_line[i])
                    i += 1
                if i < n and raw_line[i] == quote:
                    i += 1
                tokens.append("".join(buf))
                continue
            buf = []
            while i < n and raw_line[i] not in " \t\r#{}":
                buf.append(raw_line[i])
                i += 1
            tokens.append("".join(buf))
        return tokens

    def parse(self, text: str) -> DirectiveNode:
        root = DirectiveNode(name="__caddy_root__", args=[], line=1, context="caddy")
        stack: list[DirectiveNode] = [root]

        for lineno, raw_line in enumerate(text.splitlines(), start=1):
            toks = self._split_line_tokens(raw_line)
            if not toks:
                continue

            if toks == ["{"]:
                node = DirectiveNode(name="__global__", args=[], line=lineno, context="global")
                stack[-1].children.append(node)
                stack.append(node)
                continue

            if toks == ["}"]:
                if len(stack) > 1:
                    stack.pop()
                continue

            opens_block = False
            closes_after = False
            if toks[-1] == "}":
                closes_after = True
                toks = toks[:-1]
            if toks and toks[-1] == "{":
                opens_block = True
                toks = toks[:-1]

            if toks:
                parent = stack[-1]
                # Top-level non-global block is a site block
                if parent is root and opens_block:
                    site_name = " ".join(toks)
                    node = DirectiveNode(
                        name="site",
                        args=[site_name],
                        line=lineno,
                        context=f"site[{site_name}]",
                    )
                else:
                    name = toks[0]
                    args = toks[1:]
                    node = DirectiveNode(
                        name=name,
                        args=args,
                        line=lineno,
                        context=f"{parent.context} > {name}",
                    )
                parent.children.append(node)
                if opens_block:
                    stack.append(node)

            if closes_after and len(stack) > 1:
                stack.pop()

        return root


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def detect_proxy_format(text: str, file_path: str = "") -> str:
    lower_path = file_path.lower()
    if "caddyfile" in lower_path or lower_path.endswith(".caddy"):
        return "caddy"
    if lower_path.endswith(".conf") or "nginx" in lower_path:
        return "nginx"
    if re.search(r"\b(ssl_protocols|proxy_pass|server_tokens|location\s+)\b", text) and ";" in text:
        return "nginx"
    if re.search(r"\b(reverse_proxy|auto_https|header_up|tls\s+\{|protocols\s+tls)\b", text):
        return "caddy"
    return "nginx"


def _parse_size_bytes(size_str: str) -> int | None:
    m = re.match(r"^\s*(\d+)\s*([kKmMgG])?\s*$", size_str)
    if not m:
        return None
    val = int(m.group(1))
    unit = (m.group(2) or "").lower()
    mult = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[unit]
    return val * mult


def _parse_hsts_header(value: str) -> tuple[int | None, bool, bool]:
    max_age = None
    m = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    if m:
        max_age = int(m.group(1))
    inc_sub = bool(re.search(r"\bincludeSubDomains\b", value, re.IGNORECASE))
    preload = bool(re.search(r"\bpreload\b", value, re.IGNORECASE))
    return max_age, inc_sub, preload


def _is_remote_plaintext_http(target: str) -> bool:
    t = target.strip().strip("'\"")
    if not t.lower().startswith("http://"):
        return False
    rest = t[7:]
    host_port = rest.split("/", 1)[0]
    host = host_port.split(":", 1)[0].lower()
    if host.startswith("[") and "]" in host_port:
        host = host_port.split("]", 1)[0] + "]"
    return host not in LOOPBACK_HOSTS and not host.startswith("unix:")


def _make_finding(
    rule_id: str,
    message: str,
    file_path: str,
    line: int,
    directive: str,
    severity_override: str | None = None,
) -> EdgeFinding:
    meta = EDGE_RULES[rule_id]
    return EdgeFinding(
        rule_id=rule_id,
        severity=severity_override or meta["severity"],
        category=meta["category"],
        message=message,
        file_path=file_path,
        line=line,
        directive=directive,
        remediation=meta["remediation"],
        cwe=meta["cwe"],
    )


# ---------------------------------------------------------------------------
# Nginx Reverse Proxy & TLS 1.3 Auditor
# ---------------------------------------------------------------------------


def audit_nginx_config(
    text: str,
    file_path: str = "nginx.conf",
    strict_tls13: bool = True,
    require_mtls: bool = False,
) -> list[EdgeFinding]:
    root = NginxConfigParser().parse(text)
    findings: list[EdgeFinding] = []

    http_blocks = root.find_all("http")
    servers = root.find_all("server")
    scopes = http_blocks + servers if (http_blocks or servers) else [root]

    # Collect global/http defaults for inheritance checks
    http_directives: dict[str, list[DirectiveNode]] = {}
    for hb in http_blocks:
        for ch in hb.children:
            http_directives.setdefault(ch.name.lower(), []).append(ch)
    for ch in root.children:
        if ch.name.lower() not in ("http", "server", "events", "stream"):
            http_directives.setdefault(ch.name.lower(), []).append(ch)

    def effective_nodes(server: DirectiveNode, dname: str) -> list[DirectiveNode]:
        local = server.direct_children(dname)
        return local if local else http_directives.get(dname.lower(), [])

    def all_in_server(server: DirectiveNode, dname: str) -> list[DirectiveNode]:
        return server.find_all(dname) + http_directives.get(dname.lower(), [])

    # Check server_tokens globally or per server (EDGE-010)
    all_server_tokens = root.find_all("server_tokens")
    if not all_server_tokens:
        findings.append(
            _make_finding(
                "EDGE-010",
                "Nginx 'server_tokens off;' is not configured; default setting discloses exact Nginx version.",
                file_path,
                1,
                "server_tokens",
            )
        )
    else:
        for st in all_server_tokens:
            if not st.args or st.args[0].lower() != "off":
                findings.append(
                    _make_finding(
                        "EDGE-010",
                        f"Nginx 'server_tokens {' '.join(st.args)}' leaks server version metadata.",
                        file_path,
                        st.line,
                        f"server_tokens {' '.join(st.args)}",
                    )
                )

    # Check global / http-level smuggling & timeout settings
    for node in root.find_all("ignore_invalid_headers"):
        if node.args and node.args[0].lower() == "off":
            findings.append(
                _make_finding(
                    "EDGE-014",
                    "'ignore_invalid_headers off;' allows malformed headers that can trigger request smuggling.",
                    file_path,
                    node.line,
                    "ignore_invalid_headers off",
                )
            )
    for node in root.find_all("underscores_in_headers"):
        if node.args and node.args[0].lower() == "on":
            findings.append(
                _make_finding(
                    "EDGE-014",
                    "'underscores_in_headers on;' introduces header-name ambiguity between proxy and upstream parsers.",
                    file_path,
                    node.line,
                    "underscores_in_headers on",
                )
            )
    for node in root.find_all("merge_slashes"):
        if node.args and node.args[0].lower() == "off":
            findings.append(
                _make_finding(
                    "EDGE-014",
                    "'merge_slashes off;' can create path normalization discrepancies and access-control bypasses.",
                    file_path,
                    node.line,
                    "merge_slashes off",
                )
            )

    # Inspect each server block (or root if bare snippet)
    target_servers = servers if servers else [root]
    has_catchall_reject = False
    for srv in target_servers:
        listens = srv.direct_children("listen")
        snames = srv.direct_children("server_name")
        returns = srv.find_all("return")
        is_default = any("default_server" in [a.lower() for a in l.args] for l in listens)
        is_catchall_name = any(any(a in ("_", '""', "") for a in sn.args) for sn in snames)
        if (is_default or is_catchall_name) and any(r.args and r.args[0] in ("444", "400", "403") for r in returns):
            has_catchall_reject = True

    for srv in target_servers:
        listens = srv.direct_children("listen")
        is_tls_server = any(
            any(tok.lower() in ("ssl", "443", "quic") or tok.endswith(":443") for tok in l.args)
            for l in listens
        ) or bool(srv.find_all("ssl_certificate") or srv.find_all("ssl_protocols"))

        is_http_port80 = any(
            any(tok == "80" or tok.endswith(":80") for tok in l.args)
            and not any(tok.lower() == "ssl" for tok in l.args)
            for l in listens
        )
        is_reject_only = any(
            r.args and r.args[0] in ("444", "400", "403") for r in srv.direct_children("return")
        ) and not srv.find_all("proxy_pass")

        # EDGE-011: Plaintext HTTP listener without permanent HTTPS redirect
        is_redirect_only = False
        if is_http_port80 and not is_reject_only:
            has_https_redirect = False
            for r in srv.find_all("return"):
                if len(r.args) >= 2 and r.args[0] in ("301", "308") and "https://" in r.args[1].lower():
                    has_https_redirect = True
            for rw in srv.find_all("rewrite"):
                if any("https://" in a.lower() for a in rw.args):
                    has_https_redirect = True
            if not has_https_redirect:
                findings.append(
                    _make_finding(
                        "EDGE-011",
                        "Plaintext port 80 server block does not enforce a 301/308 redirect to HTTPS.",
                        file_path,
                        listens[0].line if listens else srv.line,
                        "listen 80",
                    )
                )
            elif not is_tls_server and not srv.find_all("proxy_pass"):
                is_redirect_only = True

        if is_reject_only or is_redirect_only:
            continue

        # --- TLS-specific checks (EDGE-001 through EDGE-009) ---
        if is_tls_server:
            proto_nodes = effective_nodes(srv, "ssl_protocols")
            if not proto_nodes:
                findings.append(
                    _make_finding(
                        "EDGE-002",
                        "Directive 'ssl_protocols' is omitted; Nginx defaults may permit older TLS versions.",
                        file_path,
                        srv.line,
                        "ssl_protocols",
                    )
                )
            else:
                for pn in proto_nodes:
                    protos_lower = [p.lower() for p in pn.args]
                    legacy_found = [p for p in pn.args if p.lower() in LEGACY_PROTOCOLS]
                    if legacy_found:
                        findings.append(
                            _make_finding(
                                "EDGE-001",
                                f"Deprecated protocol(s) enabled in ssl_protocols: {', '.join(legacy_found)}.",
                                file_path,
                                pn.line,
                                f"ssl_protocols {' '.join(pn.args)}",
                            )
                        )
                    if "tlsv1.3" not in protos_lower:
                        findings.append(
                            _make_finding(
                                "EDGE-002",
                                f"TLSv1.3 is not enabled in ssl_protocols ({' '.join(pn.args)}).",
                                file_path,
                                pn.line,
                                f"ssl_protocols {' '.join(pn.args)}",
                            )
                        )
                    elif strict_tls13 and "tlsv1.2" in protos_lower:
                        findings.append(
                            _make_finding(
                                "EDGE-002",
                                "TLSv1.2 downgrade surface is still permitted under strict TLS 1.3 hardening policy.",
                                file_path,
                                pn.line,
                                f"ssl_protocols {' '.join(pn.args)}",
                                severity_override="MEDIUM",
                            )
                        )

            # EDGE-003 & EDGE-004: Ciphers & TLS 1.3 AEAD suites
            cipher_nodes = effective_nodes(srv, "ssl_ciphers")
            conf_cmds = effective_nodes(srv, "ssl_conf_command")
            tls13_suite_vals: list[tuple[str, int]] = []
            for cc in conf_cmds:
                if len(cc.args) >= 2 and cc.args[0].lower() == "ciphersuites":
                    tls13_suite_vals.append((cc.args[1], cc.line))

            for cn in cipher_nodes:
                raw_c = " ".join(cn.args)
                for suite in re.split(r"[:,\s]+", raw_c):
                    s = suite.strip()
                    if not s or s.startswith("!") or s.startswith("-"):
                        continue
                    sl = s.lower()
                    if any(w in sl for w in WEAK_CIPHER_TOKENS) or STATIC_RSA_CIPHER_RE.search(s):
                        findings.append(
                            _make_finding(
                                "EDGE-003",
                                f"Weak or non-forward-secret cipher token '{s}' found in ssl_ciphers.",
                                file_path,
                                cn.line,
                                f"ssl_ciphers {raw_c}",
                            )
                        )
                        break

            # Verify TLS 1.3 AEAD suites presence
            combined_aead_text = " ".join(v for v, _ in tls13_suite_vals) + " " + " ".join(
                " ".join(cn.args) for cn in cipher_nodes
            )
            missing_aead = [s for s in sorted(RECOMMENDED_TLS13_AEAD) if s not in combined_aead_text]
            if missing_aead:
                line_ref = tls13_suite_vals[0][1] if tls13_suite_vals else (cipher_nodes[0].line if cipher_nodes else srv.line)
                findings.append(
                    _make_finding(
                        "EDGE-004",
                        f"Missing recommended TLS 1.3 AEAD suite(s): {', '.join(missing_aead)}.",
                        file_path,
                        line_ref,
                        "ssl_conf_command Ciphersuites",
                    )
                )

            # EDGE-005: Key exchange curves / ECDHE
            curve_nodes = effective_nodes(srv, "ssl_ecdh_curve")
            if not curve_nodes:
                findings.append(
                    _make_finding(
                        "EDGE-005",
                        "No explicit 'ssl_ecdh_curve' configured; pin X25519/secp384r1 (and post-quantum hybrid X25519MLKEM768 if OpenSSL 3.5+).",
                        file_path,
                        srv.line,
                        "ssl_ecdh_curve",
                    )
                )
            else:
                for cv in curve_nodes:
                    curves = [c.strip().lower() for c in re.split(r"[:,\s]+", " ".join(cv.args)) if c.strip()]
                    weak_c = [c for c in curves if c in WEAK_CURVES]
                    if weak_c:
                        findings.append(
                            _make_finding(
                                "EDGE-005",
                                f"Weak elliptic curve(s) configured in ssl_ecdh_curve: {', '.join(weak_c)}.",
                                file_path,
                                cv.line,
                                f"ssl_ecdh_curve {' '.join(cv.args)}",
                            )
                        )
                    elif not any(c in STRONG_CURVES for c in curves):
                        findings.append(
                            _make_finding(
                                "EDGE-005",
                                f"ssl_ecdh_curve ({' '.join(cv.args)}) lacks modern X25519 or secp384r1 group.",
                                file_path,
                                cv.line,
                                f"ssl_ecdh_curve {' '.join(cv.args)}",
                            )
                        )

            # EDGE-006: 0-RTT Early Data anti-replay protection
            early_nodes = effective_nodes(srv, "ssl_early_data")
            for en in early_nodes:
                if en.args and en.args[0].lower() == "on":
                    proxy_headers = srv.find_all("proxy_set_header") + http_directives.get("proxy_set_header", [])
                    forwards_early = any(
                        len(ph.args) >= 2
                        and ph.args[0].lower() == "early-data"
                        and "$ssl_early_data" in ph.args[1]
                        for ph in proxy_headers
                    )
                    if not forwards_early:
                        findings.append(
                            _make_finding(
                                "EDGE-006",
                                "'ssl_early_data on;' enabled without forwarding 'Early-Data $ssl_early_data' anti-replay signal.",
                                file_path,
                                en.line,
                                "ssl_early_data on",
                            )
                        )

            # EDGE-007: Session tickets PFS check
            ticket_nodes = effective_nodes(srv, "ssl_session_tickets")
            ticket_keys = effective_nodes(srv, "ssl_session_ticket_key")
            if not ticket_nodes:
                findings.append(
                    _make_finding(
                        "EDGE-007",
                        "'ssl_session_tickets off;' is not explicitly set; default OpenSSL tickets weaken forward secrecy unless keys rotate.",
                        file_path,
                        srv.line,
                        "ssl_session_tickets",
                    )
                )
            else:
                for tn in ticket_nodes:
                    if tn.args and tn.args[0].lower() == "on" and not ticket_keys:
                        findings.append(
                            _make_finding(
                                "EDGE-007",
                                "'ssl_session_tickets on;' enabled without explicit 'ssl_session_ticket_key' rotation files.",
                                file_path,
                                tn.line,
                                "ssl_session_tickets on",
                            )
                        )

            # EDGE-008: OCSP Stapling
            stapling = effective_nodes(srv, "ssl_stapling")
            stapling_verify = effective_nodes(srv, "ssl_stapling_verify")
            trusted_cert = effective_nodes(srv, "ssl_trusted_certificate")
            resolver = effective_nodes(srv, "resolver")
            stapling_on = any(n.args and n.args[0].lower() == "on" for n in stapling)
            verify_on = any(n.args and n.args[0].lower() == "on" for n in stapling_verify)
            if not (stapling_on and verify_on and trusted_cert and resolver):
                missing_parts = []
                if not stapling_on:
                    missing_parts.append("ssl_stapling on")
                if not verify_on:
                    missing_parts.append("ssl_stapling_verify on")
                if not trusted_cert:
                    missing_parts.append("ssl_trusted_certificate")
                if not resolver:
                    missing_parts.append("resolver")
                findings.append(
                    _make_finding(
                        "EDGE-008",
                        f"Incomplete OCSP Stapling configuration; missing: {', '.join(missing_parts)}.",
                        file_path,
                        stapling[0].line if stapling else srv.line,
                        "ssl_stapling",
                    )
                )

            # EDGE-009: HSTS Preload validation
            add_headers = effective_nodes(srv, "add_header")
            hsts_nodes = [h for h in add_headers if h.args and h.args[0].lower() == "strict-transport-security"]
            if not hsts_nodes:
                findings.append(
                    _make_finding(
                        "EDGE-009",
                        "Missing 'Strict-Transport-Security' header on TLS server block.",
                        file_path,
                        srv.line,
                        "add_header Strict-Transport-Security",
                    )
                )
            else:
                for hn in hsts_nodes:
                    hval = hn.args[1] if len(hn.args) >= 2 else ""
                    has_always = any(a.lower() == "always" for a in hn.args[2:])
                    max_age, inc_sub, preload = _parse_hsts_header(hval)
                    issues = []
                    if max_age is None or max_age < 31536000:
                        issues.append(f"max-age={max_age} < 31536000")
                    if not inc_sub:
                        issues.append("missing includeSubDomains")
                    if not preload:
                        issues.append("missing preload")
                    if not has_always:
                        issues.append("missing Nginx 'always' flag")
                    if issues:
                        findings.append(
                            _make_finding(
                                "EDGE-009",
                                f"HSTS Preload policy non-compliant ({'; '.join(issues)}).",
                                file_path,
                                hn.line,
                                f"add_header Strict-Transport-Security {hval}",
                            )
                        )

        # --- Proxy, Header, Smuggling, Limits, Upstream & mTLS checks (EDGE-012 – EDGE-020) ---
        proxy_passes = srv.find_all("proxy_pass")
        all_proxy_headers = all_in_server(srv, "proxy_set_header")

        if proxy_passes:
            # EDGE-012: X-Forwarded-For & X-Real-IP spoofing check
            xff_nodes = [h for h in all_proxy_headers if h.args and h.args[0].lower() == "x-forwarded-for"]
            xri_nodes = [h for h in all_proxy_headers if h.args and h.args[0].lower() == "x-real-ip"]
            if not xff_nodes:
                findings.append(
                    _make_finding(
                        "EDGE-012",
                        "Reverse proxy omits 'proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;'.",
                        file_path,
                        proxy_passes[0].line,
                        "proxy_set_header X-Forwarded-For",
                    )
                )
            else:
                for xff in xff_nodes:
                    val = xff.args[1] if len(xff.args) >= 2 else ""
                    if "$http_x_forwarded_for" in val and "$proxy_add_x_forwarded_for" not in val:
                        findings.append(
                            _make_finding(
                                "EDGE-012",
                                f"X-Forwarded-For blindly forwards client-controlled '{val}' without appending $remote_addr.",
                                file_path,
                                xff.line,
                                f"proxy_set_header X-Forwarded-For {val}",
                            )
                        )
            if not xri_nodes:
                findings.append(
                    _make_finding(
                        "EDGE-012",
                        "Reverse proxy omits 'proxy_set_header X-Real-IP $remote_addr;'.",
                        file_path,
                        proxy_passes[0].line,
                        "proxy_set_header X-Real-IP",
                    )
                )
            else:
                for xri in xri_nodes:
                    val = xri.args[1] if len(xri.args) >= 2 else ""
                    if "$http_" in val:
                        findings.append(
                            _make_finding(
                                "EDGE-012",
                                f"X-Real-IP uses spoofable client header '{val}' instead of '$remote_addr'.",
                                file_path,
                                xri.line,
                                f"proxy_set_header X-Real-IP {val}",
                            )
                        )

            # EDGE-013: Host header injection / untrusted forwarded host
            host_nodes = [h for h in all_proxy_headers if h.args and h.args[0].lower() == "host"]
            xfh_nodes = [h for h in all_proxy_headers if h.args and h.args[0].lower() == "x-forwarded-host"]
            snames = srv.direct_children("server_name")
            has_wildcard_sname = not snames or any(any("*" in a or a == "_" for a in sn.args) for sn in snames)
            for hn in host_nodes:
                val = hn.args[1] if len(hn.args) >= 2 else ""
                if val == "$http_host" and (has_wildcard_sname or not has_catchall_reject):
                    findings.append(
                        _make_finding(
                            "EDGE-013",
                            "Forwarding raw '$http_host' without a strict server_name allowlist and default catch-all 444 server enables Host header injection.",
                            file_path,
                            hn.line,
                            f"proxy_set_header Host {val}",
                        )
                    )
            for xfh in xfh_nodes:
                val = xfh.args[1] if len(xfh.args) >= 2 else ""
                if "$http_x_forwarded_host" in val or "$http_host" in val:
                    findings.append(
                        _make_finding(
                            "EDGE-013",
                            f"Forwarding untrusted X-Forwarded-Host '{val}' allows password-reset and cache-poisoning host hijacks.",
                            file_path,
                            xfh.line,
                            f"proxy_set_header X-Forwarded-Host {val}",
                        )
                    )

            # EDGE-014: HTTP/1.1 & Connection header hygiene for smuggling prevention
            http_ver_nodes = all_in_server(srv, "proxy_http_version")
            if not http_ver_nodes or any(n.args and n.args[0] != "1.1" for n in http_ver_nodes):
                line_r = http_ver_nodes[0].line if http_ver_nodes else proxy_passes[0].line
                findings.append(
                    _make_finding(
                        "EDGE-014",
                        "Upstream proxy_http_version is not pinned to 1.1; HTTP/1.0 fallback breaks chunked/keepalive framing.",
                        file_path,
                        line_r,
                        "proxy_http_version",
                    )
                )
            conn_headers = [h for h in all_proxy_headers if h.args and h.args[0].lower() == "connection"]
            if not conn_headers:
                findings.append(
                    _make_finding(
                        "EDGE-014",
                        "Missing 'proxy_set_header Connection \"\";' to strip client-injected hop-by-hop Connection headers.",
                        file_path,
                        proxy_passes[0].line,
                        "proxy_set_header Connection",
                    )
                )

            # EDGE-016: Plaintext remote upstream
            has_https_upstream = False
            for pp in proxy_passes:
                target = pp.args[0] if pp.args else ""
                if target.lower().startswith("https://"):
                    has_https_upstream = True
                elif _is_remote_plaintext_http(target):
                    findings.append(
                        _make_finding(
                            "EDGE-016",
                            f"Remote upstream '{target}' uses unencrypted HTTP instead of HTTPS/mTLS.",
                            file_path,
                            pp.line,
                            f"proxy_pass {target}",
                        )
                    )

            # EDGE-017: Upstream TLS verification
            if has_https_upstream:
                p_verify = all_in_server(srv, "proxy_ssl_verify")
                p_sni = all_in_server(srv, "proxy_ssl_server_name")
                p_ca = all_in_server(srv, "proxy_ssl_trusted_certificate")
                if not p_verify or any(n.args and n.args[0].lower() != "on" for n in p_verify):
                    findings.append(
                        _make_finding(
                            "EDGE-017",
                            "HTTPS upstream lacks 'proxy_ssl_verify on;', allowing MITM impersonation of backend services.",
                            file_path,
                            p_verify[0].line if p_verify else proxy_passes[0].line,
                            "proxy_ssl_verify",
                        )
                    )
                if not p_sni or any(n.args and n.args[0].lower() != "on" for n in p_sni):
                    findings.append(
                        _make_finding(
                            "EDGE-017",
                            "HTTPS upstream lacks 'proxy_ssl_server_name on;', breaking SNI certificate validation.",
                            file_path,
                            p_sni[0].line if p_sni else proxy_passes[0].line,
                            "proxy_ssl_server_name",
                        )
                    )
                if not p_ca:
                    findings.append(
                        _make_finding(
                            "EDGE-017",
                            "HTTPS upstream lacks 'proxy_ssl_trusted_certificate' CA trust bundle.",
                            file_path,
                            proxy_passes[0].line,
                            "proxy_ssl_trusted_certificate",
                        )
                    )

            # EDGE-020: HTTPoxy sanitization & rate limiting
            proxy_strip = any(
                h.args and h.args[0].lower() == "proxy" and (len(h.args) < 2 or h.args[1] == "")
                for h in all_proxy_headers
            )
            if not proxy_strip:
                findings.append(
                    _make_finding(
                        "EDGE-020",
                        "Missing 'proxy_set_header Proxy \"\";' to neutralize HTTPoxy (CVE-2016-5385) CGI/upstream proxy hijacks.",
                        file_path,
                        proxy_passes[0].line,
                        "proxy_set_header Proxy",
                    )
                )

        # EDGE-015: Body size & Slowloris timeout hardening
        body_limits = effective_nodes(srv, "client_max_body_size")
        if not body_limits:
            findings.append(
                _make_finding(
                    "EDGE-015",
                    "Directive 'client_max_body_size' is not explicitly bounded.",
                    file_path,
                    srv.line,
                    "client_max_body_size",
                )
            )
        else:
            for bl in body_limits:
                sz = _parse_size_bytes(bl.args[0]) if bl.args else None
                if sz == 0 or (sz is not None and sz > 50 * 1024 * 1024):
                    findings.append(
                        _make_finding(
                            "EDGE-015",
                            f"'client_max_body_size {' '.join(bl.args)}' is unbounded or exceeds 50MB edge threshold.",
                            file_path,
                            bl.line,
                            f"client_max_body_size {' '.join(bl.args)}",
                        )
                    )
        body_to = effective_nodes(srv, "client_body_timeout")
        hdr_to = effective_nodes(srv, "client_header_timeout")
        if not body_to or not hdr_to:
            findings.append(
                _make_finding(
                    "EDGE-015",
                    "Missing explicit 'client_body_timeout' or 'client_header_timeout' Slowloris defense.",
                    file_path,
                    srv.line,
                    "client_header_timeout",
                )
            )

        # EDGE-018: mTLS governance
        verify_client = effective_nodes(srv, "ssl_verify_client")
        client_ca = effective_nodes(srv, "ssl_client_certificate")
        for vc in verify_client:
            mode = vc.args[0].lower() if vc.args else ""
            if mode == "optional_no_ca":
                findings.append(
                    _make_finding(
                        "EDGE-018",
                        "'ssl_verify_client optional_no_ca;' accepts self-signed/untrusted client certificates without CA validation.",
                        file_path,
                        vc.line,
                        "ssl_verify_client optional_no_ca",
                    )
                )
            elif mode in ("on", "optional") and not client_ca:
                findings.append(
                    _make_finding(
                        "EDGE-018",
                        f"'ssl_verify_client {mode};' configured without 'ssl_client_certificate' trust anchor.",
                        file_path,
                        vc.line,
                        f"ssl_verify_client {mode}",
                    )
                )
        if require_mtls and not any(vc.args and vc.args[0].lower() == "on" for vc in verify_client):
            findings.append(
                _make_finding(
                    "EDGE-018",
                    "Zero-trust mTLS policy requires 'ssl_verify_client on;' with trusted CA bundle.",
                    file_path,
                    srv.line,
                    "ssl_verify_client",
                )
            )
        p_mtls_cert = all_in_server(srv, "proxy_ssl_certificate")
        p_mtls_key = all_in_server(srv, "proxy_ssl_certificate_key")
        if bool(p_mtls_cert) ^ bool(p_mtls_key):
            findings.append(
                _make_finding(
                    "EDGE-018",
                    "Upstream mTLS pair incomplete: both proxy_ssl_certificate and proxy_ssl_certificate_key are required.",
                    file_path,
                    (p_mtls_cert or p_mtls_key)[0].line,
                    "proxy_ssl_certificate",
                )
            )

        # EDGE-019: Edge security headers & Nginx add_header inheritance drop
        srv_headers = {
            h.args[0].lower(): h
            for h in effective_nodes(srv, "add_header")
            if h.args
        }
        required_edge_headers = ("x-content-type-options", "referrer-policy", "permissions-policy")
        missing_hdrs = [h for h in required_edge_headers if h not in srv_headers]
        if missing_hdrs and is_tls_server:
            findings.append(
                _make_finding(
                    "EDGE-019",
                    f"Missing baseline edge security header(s): {', '.join(missing_hdrs)}.",
                    file_path,
                    srv.line,
                    "add_header",
                )
            )
        # Check child location blocks defining add_header without re-emitting HSTS
        if "strict-transport-security" in srv_headers:
            for loc in srv.find_all("location"):
                loc_add = loc.direct_children("add_header")
                if loc_add:
                    loc_names = {h.args[0].lower() for h in loc_add if h.args}
                    if "strict-transport-security" not in loc_names:
                        findings.append(
                            _make_finding(
                                "EDGE-019",
                                f"Location '{' '.join(loc.args)}' defines add_header and silently drops parent Strict-Transport-Security due to Nginx inheritance rules.",
                                file_path,
                                loc_add[0].line,
                                f"location {' '.join(loc.args)}",
                            )
                        )

        # EDGE-020: Rate limiting & alias trailing-slash traversal hazard
        has_rate_limit = bool(all_in_server(srv, "limit_req") or all_in_server(srv, "limit_conn"))
        if not has_rate_limit and is_tls_server:
            findings.append(
                _make_finding(
                    "EDGE-020",
                    "TLS server block defines no 'limit_req' or 'limit_conn' edge throttling policy.",
                    file_path,
                    srv.line,
                    "limit_req",
                )
            )
        for loc in srv.find_all("location"):
            loc_path = loc.args[-1] if loc.args else ""
            for al in loc.direct_children("alias"):
                al_path = al.args[0] if al.args else ""
                if al_path.endswith("/") and loc_path.startswith("/") and not loc_path.endswith("/"):
                    findings.append(
                        _make_finding(
                            "EDGE-020",
                            f"Off-by-slash alias traversal hazard: location '{loc_path}' lacks trailing '/' while alias '{al_path}' ends with '/'.",
                            file_path,
                            al.line,
                            f"alias {al_path}",
                            severity_override="HIGH",
                        )
                    )

    return findings


# ---------------------------------------------------------------------------
# Caddyfile Reverse Proxy & TLS 1.3 Auditor
# ---------------------------------------------------------------------------


def audit_caddyfile(
    text: str,
    file_path: str = "Caddyfile",
    strict_tls13: bool = True,
    require_mtls: bool = False,
) -> list[EdgeFinding]:
    root = CaddyfileParser().parse(text)
    findings: list[EdgeFinding] = []

    global_blocks = [c for c in root.children if c.name == "__global__"]
    site_blocks = [c for c in root.children if c.name == "site"]

    # Check global auto_https & servers timeouts
    auto_https_disabled = False
    has_trusted_proxies = False
    for gb in global_blocks:
        for ah in gb.find_all("auto_https"):
            if ah.args and ah.args[0].lower() in ("off", "disable_redirects"):
                auto_https_disabled = True
                findings.append(
                    _make_finding(
                        "EDGE-011",
                        f"Global 'auto_https {' '.join(ah.args)}' disables automatic HTTPS provisioning or HTTP->HTTPS redirects.",
                        file_path,
                        ah.line,
                        f"auto_https {' '.join(ah.args)}",
                    )
                )
        if gb.find_all("trusted_proxies"):
            has_trusted_proxies = True

    if not site_blocks:
        site_blocks = [root]

    for site in site_blocks:
        site_addr = site.args[0] if site.args else ""
        is_http_site = site_addr.lower().startswith("http://") or ":80" in site_addr
        if is_http_site and not any(r.name.lower() == "redir" and any("https://" in a.lower() for a in r.args) for r in site.children):
            findings.append(
                _make_finding(
                    "EDGE-011",
                    f"Caddy site '{site_addr}' listens on plaintext HTTP without redirecting to HTTPS.",
                    file_path,
                    site.line,
                    site_addr,
                )
            )
            continue

        # TLS block checks
        tls_nodes = site.find_all("tls")
        proto_nodes: list[DirectiveNode] = []
        cipher_nodes: list[DirectiveNode] = []
        curve_nodes: list[DirectiveNode] = []
        client_auth_nodes: list[DirectiveNode] = []
        for tn in tls_nodes:
            proto_nodes.extend(tn.find_all("protocols"))
            cipher_nodes.extend(tn.find_all("ciphers"))
            curve_nodes.extend(tn.find_all("curves"))
            client_auth_nodes.extend(tn.find_all("client_auth"))
            for oc in tn.find_all("ocsp_stapling"):
                if oc.args and oc.args[0].lower() == "off":
                    findings.append(
                        _make_finding(
                            "EDGE-008",
                            "Caddy OCSP stapling explicitly disabled ('ocsp_stapling off').",
                            file_path,
                            oc.line,
                            "ocsp_stapling off",
                        )
                    )

        if not proto_nodes:
            if strict_tls13:
                findings.append(
                    _make_finding(
                        "EDGE-002",
                        f"Caddy site '{site_addr}' omits explicit 'protocols tls1.3'; Caddy default permits TLS 1.2.",
                        file_path,
                        site.line,
                        "protocols tls1.3",
                        severity_override="MEDIUM",
                    )
                )
        else:
            for pn in proto_nodes:
                p_low = [a.lower() for a in pn.args]
                legacy = [a for a in pn.args if a.lower() in LEGACY_PROTOCOLS]
                if legacy:
                    findings.append(
                        _make_finding(
                            "EDGE-001",
                            f"Caddy TLS block permits deprecated protocol(s): {', '.join(legacy)}.",
                            file_path,
                            pn.line,
                            f"protocols {' '.join(pn.args)}",
                        )
                    )
                if "tls1.3" not in p_low:
                    findings.append(
                        _make_finding(
                            "EDGE-002",
                            f"Caddy TLS protocols ({' '.join(pn.args)}) do not include tls1.3.",
                            file_path,
                            pn.line,
                            f"protocols {' '.join(pn.args)}",
                        )
                    )
                elif strict_tls13 and "tls1.2" in p_low:
                    findings.append(
                        _make_finding(
                            "EDGE-002",
                            f"Caddy TLS protocols ({' '.join(pn.args)}) allow TLS 1.2 under strict TLS 1.3 policy.",
                            file_path,
                            pn.line,
                            f"protocols {' '.join(pn.args)}",
                            severity_override="MEDIUM",
                        )
                    )

        for cn in cipher_nodes:
            for c in cn.args:
                cl = c.lower()
                if any(w in cl for w in WEAK_CIPHER_TOKENS) or STATIC_RSA_CIPHER_RE.search(c):
                    findings.append(
                        _make_finding(
                            "EDGE-003",
                            f"Weak cipher suite '{c}' configured in Caddy tls ciphers.",
                            file_path,
                            cn.line,
                            f"ciphers {' '.join(cn.args)}",
                        )
                    )
                    break

        if curve_nodes:
            for cv in curve_nodes:
                curves_l = [a.lower() for a in cv.args]
                if any(c in WEAK_CURVES for c in curves_l):
                    findings.append(
                        _make_finding(
                            "EDGE-005",
                            f"Weak elliptic curve configured in Caddy curves: {' '.join(cv.args)}.",
                            file_path,
                            cv.line,
                            f"curves {' '.join(cv.args)}",
                        )
                    )
                elif not any(c in STRONG_CURVES for c in curves_l):
                    findings.append(
                        _make_finding(
                            "EDGE-005",
                            f"Caddy curves ({' '.join(cv.args)}) omit x25519/secp384r1.",
                            file_path,
                            cv.line,
                            f"curves {' '.join(cv.args)}",
                        )
                    )

        # Headers: HSTS, -Server, security headers
        header_blocks = site.find_all("header")
        hsts_val = None
        hsts_line = site.line
        server_stripped = False
        sec_headers_seen: set[str] = set()

        for hb in header_blocks:
            # Inline single-line header: `header Strict-Transport-Security "..."` or `header -Server`
            entries: list[tuple[str, str, int]] = []
            if hb.args:
                entries.append((hb.args[0], " ".join(hb.args[1:]), hb.line))
            for ch in hb.children:
                entries.append((ch.name, " ".join(ch.args), ch.line))
            for hname, hval, hline in entries:
                hl = hname.lower()
                if hl == "-server":
                    server_stripped = True
                elif hl == "strict-transport-security":
                    hsts_val = hval
                    hsts_line = hline
                elif hl in ("x-content-type-options", "referrer-policy", "permissions-policy"):
                    sec_headers_seen.add(hl)

        if not server_stripped:
            findings.append(
                _make_finding(
                    "EDGE-010",
                    f"Caddy site '{site_addr}' does not strip the default 'Server: Caddy' header ('-Server').",
                    file_path,
                    site.line,
                    "header -Server",
                )
            )

        if hsts_val is None:
            findings.append(
                _make_finding(
                    "EDGE-009",
                    f"Caddy site '{site_addr}' omits Strict-Transport-Security header.",
                    file_path,
                    site.line,
                    "header Strict-Transport-Security",
                )
            )
        else:
            max_age, inc_sub, preload = _parse_hsts_header(hsts_val)
            issues = []
            if max_age is None or max_age < 31536000:
                issues.append(f"max-age={max_age} < 31536000")
            if not inc_sub:
                issues.append("missing includeSubDomains")
            if not preload:
                issues.append("missing preload")
            if issues:
                findings.append(
                    _make_finding(
                        "EDGE-009",
                        f"Caddy HSTS header non-compliant ({'; '.join(issues)}).",
                        file_path,
                        hsts_line,
                        f"Strict-Transport-Security {hsts_val}",
                    )
                )

        missing_sec = [h for h in ("x-content-type-options", "referrer-policy", "permissions-policy") if h not in sec_headers_seen]
        if missing_sec:
            findings.append(
                _make_finding(
                    "EDGE-019",
                    f"Caddy site '{site_addr}' missing security response header(s): {', '.join(missing_sec)}.",
                    file_path,
                    site.line,
                    "header",
                )
            )

        # Request body limit check (EDGE-015)
        rb_nodes = site.find_all("request_body")
        if not rb_nodes:
            findings.append(
                _make_finding(
                    "EDGE-015",
                    f"Caddy site '{site_addr}' does not set 'request_body {{ max_size ... }}' limit.",
                    file_path,
                    site.line,
                    "request_body",
                )
            )

        # Reverse proxy checks
        for rp in site.find_all("reverse_proxy"):
            upstreams = [a for a in rp.args if not a.startswith("@") and not a.startswith("/")]
            for up in upstreams:
                if _is_remote_plaintext_http(up):
                    findings.append(
                        _make_finding(
                            "EDGE-016",
                            f"Caddy reverse_proxy forwards to plaintext remote upstream '{up}'.",
                            file_path,
                            rp.line,
                            f"reverse_proxy {up}",
                        )
                    )
            for hu in rp.find_all("header_up"):
                if len(hu.args) >= 2:
                    hn, hv = hu.args[0].lower(), hu.args[1]
                    if hn == "x-forwarded-for" and "http.request.header.X-Forwarded-For" in hv and not has_trusted_proxies:
                        findings.append(
                            _make_finding(
                                "EDGE-012",
                                "Caddy header_up passes client X-Forwarded-For without global trusted_proxies.",
                                file_path,
                                hu.line,
                                f"header_up {' '.join(hu.args)}",
                            )
                        )
                    if hn == "x-forwarded-host" and "http.request.header" in hv:
                        findings.append(
                            _make_finding(
                                "EDGE-013",
                                "Caddy header_up forwards untrusted client X-Forwarded-Host.",
                                file_path,
                                hu.line,
                                f"header_up {' '.join(hu.args)}",
                            )
                        )
            for tr in rp.find_all("transport"):
                if tr.find_all("tls_insecure_skip_verify"):
                    node = tr.find_all("tls_insecure_skip_verify")[0]
                    findings.append(
                        _make_finding(
                            "EDGE-017",
                            "Caddy upstream transport disables TLS verification via 'tls_insecure_skip_verify'.",
                            file_path,
                            node.line,
                            "tls_insecure_skip_verify",
                        )
                    )

        # mTLS check (EDGE-018)
        if require_mtls and not client_auth_nodes:
            findings.append(
                _make_finding(
                    "EDGE-018",
                    f"Zero-trust mTLS policy requires Caddy 'client_auth {{ mode require_and_verify ... }}' on '{site_addr}'.",
                    file_path,
                    site.line,
                    "client_auth",
                )
            )
        for ca in client_auth_nodes:
            modes = ca.find_all("mode")
            for m in modes:
                if m.args and m.args[0].lower() in ("request", "verify_if_given"):
                    findings.append(
                        _make_finding(
                            "EDGE-018",
                            f"Caddy client_auth mode '{m.args[0]}' does not strictly require verified client certificates.",
                            file_path,
                            m.line,
                            f"mode {m.args[0]}",
                        )
                    )

    return findings


def audit_proxy_config(
    text: str,
    file_path: str = "nginx.conf",
    fmt: str | None = None,
    strict_tls13: bool = True,
    require_mtls: bool = False,
) -> list[EdgeFinding]:
    detected = (fmt or detect_proxy_format(text, file_path)).lower()
    if detected == "caddy":
        return audit_caddyfile(text, file_path=file_path, strict_tls13=strict_tls13, require_mtls=require_mtls)
    return audit_nginx_config(text, file_path=file_path, strict_tls13=strict_tls13, require_mtls=require_mtls)


def audit_proxy_file(
    path: str | Path,
    fmt: str | None = None,
    strict_tls13: bool = True,
    require_mtls: bool = False,
) -> list[EdgeFinding]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    return audit_proxy_config(text, file_path=str(p), fmt=fmt, strict_tls13=strict_tls13, require_mtls=require_mtls)


def summarize_findings(findings: Sequence[EdgeFinding]) -> dict[str, object]:
    counts = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "total": len(findings),
        "by_severity": counts,
        "rules_triggered": sorted({f.rule_id for f in findings}),
    }


if __name__ == "__main__":
    import argparse
    import sys

    ap = argparse.ArgumentParser(description="Zero-Dependency Reverse Proxy & TLS 1.3 Hardening Auditor (EDGE-001..EDGE-020)")
    ap.add_argument("config", help="Path to Nginx config or Caddyfile")
    ap.add_argument("--format", choices=["nginx", "caddy"], default=None, help="Override auto-detected proxy format")
    ap.add_argument("--allow-tls12", action="store_true", help="Allow TLS 1.2 alongside TLS 1.3 without EDGE-002 warning")
    ap.add_argument("--require-mtls", action="store_true", help="Require mTLS client verification")
    args = ap.parse_args()

    try:
        res = audit_proxy_file(
            args.config,
            fmt=args.format,
            strict_tls13=not args.allow_tls12,
            require_mtls=args.require_mtls,
        )
    except OSError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)

    payload = {"summary": summarize_findings(res), "findings": [f.to_dict() for f in res]}
    print(json.dumps(payload, indent=2))
    sys.exit(1 if any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["HIGH"] for f in res) else 0)
