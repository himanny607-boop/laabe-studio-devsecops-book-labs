#!/usr/bin/env python3
"""
test_edge_hardening_suite.py — 72-Test Zero-Dependency Verification Suite
Covers:
- Nginx & Caddyfile AST parsing (11 tests)
- EDGE-001 through EDGE-020 Reverse Proxy & TLS 1.3 hardening rules (28 tests)
- Cryptographic SRI hash computation, strongest-metadata selection & manifests (8 tests)
- SRI-001 through SRI-020 HTML, SRI, CSP Level 3 & Cross-Origin Isolation rules (20 tests)
- Unified CI Gate CLI, SARIF 2.1.0 structure & deterministic 0 / 1 / 2 exit codes (5 tests)

Run cleanly with zero bytecode artifacts:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_edge_hardening_suite.py
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

CODE_DIR = Path(__file__).resolve().parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import edge_hardening_ci_gate as gate
import sri_csp3_edge_auditor as sri_mod
import tls13_proxy_auditor as tls_mod


HARDENED_NGINX = """
http {
    server_tokens off;
    ignore_invalid_headers on;
    underscores_in_headers off;
    merge_slashes on;
    limit_req_zone $binary_remote_addr zone=edge_api:10m rate=20r/s;

    server {
        listen 80 default_server;
        server_name _;
        return 444;
    }

    server {
        listen 80;
        server_name app.example.com;
        return 301 https://$host$request_uri;
    }

    server {
        listen 443 ssl;
        http2 on;
        server_name app.example.com;

        ssl_certificate /etc/ssl/certs/app.fullchain.pem;
        ssl_certificate_key /etc/ssl/private/app.key;
        ssl_protocols TLSv1.3;
        ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
        ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;
        ssl_session_tickets off;
        ssl_early_data off;

        ssl_stapling on;
        ssl_stapling_verify on;
        ssl_trusted_certificate /etc/ssl/certs/ca-chain.pem;
        resolver 1.1.1.1 9.9.9.9 valid=300s;

        client_max_body_size 10m;
        client_body_timeout 10s;
        client_header_timeout 10s;
        limit_req zone=edge_api burst=40 nodelay;

        add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;
        add_header Permissions-Policy "geolocation=(), camera=(), microphone=()" always;

        location / {
            proxy_pass https://backend.internal:8443;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Proxy "";
            proxy_set_header Host app.example.com;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;

            proxy_ssl_verify on;
            proxy_ssl_server_name on;
            proxy_ssl_trusted_certificate /etc/ssl/certs/internal-ca.pem;
            proxy_ssl_certificate /etc/ssl/certs/proxy-client.pem;
            proxy_ssl_certificate_key /etc/ssl/private/proxy-client.key;
        }
    }
}
"""

HARDENED_CADDYFILE = """
{
    servers {
        trusted_proxies static 10.0.0.0/8
    }
}

app.example.com {
    tls {
        protocols tls1.3
        curves x25519 secp384r1
    }
    request_body {
        max_size 10MB
    }
    header {
        -Server
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "strict-origin-when-cross-origin"
        Permissions-Policy "geolocation=(), camera=()"
    }
    reverse_proxy https://backend.internal:8443 {
        header_up X-Real-IP {remote_host}
    }
}
"""

STRONG_NONCE = "R8kP2mN9vQ4xL7zB1cW6yT3jH5sF0dG8"
SAMPLE_JS_BYTES = b"console.info('Laabe Studio Edge Hardening Verified');\n"
SAMPLE_JS_SHA384 = sri_mod.compute_sri_hash(SAMPLE_JS_BYTES, "sha384")
SAMPLE_CSS_BYTES = b"body { background: #0b1615; color: #e2f8f5; }\n"
SAMPLE_CSS_SHA512 = sri_mod.compute_sri_hash(SAMPLE_CSS_BYTES, "sha512")

HARDENED_CSP = (
    f"default-src 'none'; "
    f"script-src 'nonce-{STRONG_NONCE}' 'strict-dynamic'; "
    f"style-src 'self' https://cdn.example.net; "
    f"img-src 'self'; "
    f"connect-src 'self'; "
    f"object-src 'none'; "
    f"base-uri 'none'; "
    f"form-action 'self'; "
    f"frame-ancestors 'none'; "
    f"upgrade-insecure-requests; "
    f"require-trusted-types-for 'script'; "
    f"trusted-types app-sanitizer"
)

HARDENED_HEADERS = {
    "Content-Security-Policy": HARDENED_CSP,
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
}

HARDENED_HTML = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Hardened Edge App</title>
  <link rel="stylesheet"
        href="https://cdn.example.net/ui/2.4.1/theme.min.css"
        integrity="{SAMPLE_CSS_SHA512}"
        crossorigin="anonymous"
        referrerpolicy="no-referrer">
</head>
<body>
  <main id="app"></main>
  <script src="https://cdn.example.net/sdk/4.12.0/app.min.js"
          integrity="{SAMPLE_JS_SHA384}"
          crossorigin="anonymous"
          referrerpolicy="no-referrer"
          nonce="{STRONG_NONCE}"></script>
  <script nonce="{STRONG_NONCE}">window.__BOOT__ = true;</script>
</body>
</html>
"""


def _rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


# ===========================================================================
# 1. Parser & Format Auto-Detection Tests (11 Tests)
# ===========================================================================


class TestProxyParsers(unittest.TestCase):
    def test_01_nginx_parser_comments_and_quotes(self):
        cfg = """
        # Top comment with ; and {
        server {
            add_header X-Test "hello ; world # not comment" always;
            server_name 'api.example.com';
        }
        """
        root = tls_mod.NginxConfigParser().parse(cfg)
        srvs = root.find_all("server")
        self.assertEqual(len(srvs), 1)
        hdrs = srvs[0].find_all("add_header")
        self.assertEqual(hdrs[0].args, ["X-Test", "hello ; world # not comment", "always"])

    def test_02_nginx_parser_tracks_exact_line_numbers(self):
        cfg = "http {\n    server {\n        ssl_protocols TLSv1.3;\n    }\n}\n"
        root = tls_mod.NginxConfigParser().parse(cfg)
        sp = root.find_all("ssl_protocols")[0]
        self.assertEqual(sp.line, 3)

    def test_03_nginx_parser_nested_locations(self):
        cfg = "http { server { location /a { proxy_pass http://127.0.0.1:8000; } location /b { return 200; } } }"
        root = tls_mod.NginxConfigParser().parse(cfg)
        locs = root.find_all("location")
        self.assertEqual(len(locs), 2)
        self.assertEqual(locs[0].args, ["/a"])
        self.assertEqual(locs[1].args, ["/b"])

    def test_04_nginx_parser_escaped_quotes(self):
        cfg = r'add_header X-Note "value \"quoted\" ok";'
        root = tls_mod.NginxConfigParser().parse(cfg)
        node = root.find_all("add_header")[0]
        self.assertEqual(node.args[1], 'value "quoted" ok')

    def test_05_format_detect_nginx_by_extension_and_content(self):
        self.assertEqual(tls_mod.detect_proxy_format("server { listen 443 ssl; }", "edge.conf"), "nginx")
        self.assertEqual(tls_mod.detect_proxy_format("ssl_protocols TLSv1.3;", "unknown.txt"), "nginx")

    def test_06_format_detect_caddy_by_filename_and_content(self):
        self.assertEqual(tls_mod.detect_proxy_format("example.com { }", "Caddyfile"), "caddy")
        self.assertEqual(tls_mod.detect_proxy_format("example.com {\n reverse_proxy localhost:8080\n}", "site.txt"), "caddy")

    def test_07_caddy_parser_global_and_site_blocks(self):
        root = tls_mod.CaddyfileParser().parse(HARDENED_CADDYFILE)
        globals_ = [c for c in root.children if c.name == "__global__"]
        sites = [c for c in root.children if c.name == "site"]
        self.assertEqual(len(globals_), 1)
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0].args[0], "app.example.com")

    def test_08_caddy_parser_quoted_headers_and_comments(self):
        cf = 'app.test {\n  # comment\n  header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"\n}\n'
        root = tls_mod.CaddyfileParser().parse(cf)
        hdr = root.find_all("header")[0]
        self.assertEqual(hdr.args[0], "Strict-Transport-Security")
        self.assertIn("preload", hdr.args[1])

    def test_09_caddy_parser_nested_transport(self):
        cf = "api.test {\n  reverse_proxy https://10.1.2.3:8443 {\n    transport http {\n      tls_insecure_skip_verify\n    }\n  }\n}\n"
        root = tls_mod.CaddyfileParser().parse(cf)
        self.assertEqual(len(root.find_all("tls_insecure_skip_verify")), 1)

    def test_10_caddy_parser_backtick_strings(self):
        cf = "api.test {\n  header Content-Security-Policy `default-src 'none'`\n}\n"
        root = tls_mod.CaddyfileParser().parse(cf)
        hdr = root.find_all("header")[0]
        self.assertEqual(hdr.args[1], "default-src 'none'")

    def test_11_size_parser_units(self):
        self.assertEqual(tls_mod._parse_size_bytes("10m"), 10 * 1024 * 1024)
        self.assertEqual(tls_mod._parse_size_bytes("512k"), 512 * 1024)
        self.assertEqual(tls_mod._parse_size_bytes("0"), 0)
        self.assertIsNone(tls_mod._parse_size_bytes("invalid"))


# ===========================================================================
# 2. Reverse Proxy & TLS 1.3 Rules (`EDGE-001` – `EDGE-020`) (28 Tests)
# ===========================================================================


class TestTls13ProxyAuditor(unittest.TestCase):
    def test_12_hardened_nginx_zero_findings(self):
        findings = tls_mod.audit_nginx_config(HARDENED_NGINX, strict_tls13=True)
        self.assertEqual(findings, [], f"Unexpected findings: {findings}")

    def test_13_hardened_caddyfile_zero_findings(self):
        findings = tls_mod.audit_caddyfile(HARDENED_CADDYFILE, strict_tls13=True)
        self.assertEqual(findings, [], f"Unexpected findings: {findings}")

    def test_14_edge001_nginx_legacy_tls10_tls11(self):
        cfg = HARDENED_NGINX.replace("ssl_protocols TLSv1.3;", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;")
        findings = tls_mod.audit_nginx_config(cfg)
        self.assertIn("EDGE-001", _rule_ids(findings))

    def test_15_edge001_caddy_legacy_tls11(self):
        cf = HARDENED_CADDYFILE.replace("protocols tls1.3", "protocols tls1.1 tls1.3")
        findings = tls_mod.audit_caddyfile(cf)
        self.assertIn("EDGE-001", _rule_ids(findings))

    def test_16_edge002_nginx_tls12_strict_vs_relaxed(self):
        cfg = HARDENED_NGINX.replace("ssl_protocols TLSv1.3;", "ssl_protocols TLSv1.2 TLSv1.3;")
        strict_res = tls_mod.audit_nginx_config(cfg, strict_tls13=True)
        relaxed_res = tls_mod.audit_nginx_config(cfg, strict_tls13=False)
        self.assertIn("EDGE-002", _rule_ids(strict_res))
        self.assertNotIn("EDGE-002", _rule_ids(relaxed_res))

    def test_17_edge002_nginx_missing_tls13(self):
        cfg = HARDENED_NGINX.replace("ssl_protocols TLSv1.3;", "ssl_protocols TLSv1.2;")
        res = tls_mod.audit_nginx_config(cfg, strict_tls13=False)
        self.assertIn("EDGE-002", _rule_ids(res))

    def test_18_edge003_nginx_weak_ciphers_rc4_3des_cbc_rsa(self):
        for bad in ("RC4-SHA", "DES-CBC3-SHA", "AES128-CBC-SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256"):
            cfg = HARDENED_NGINX.replace(
                "ssl_protocols TLSv1.3;",
                f"ssl_protocols TLSv1.3;\n        ssl_ciphers {bad};",
            )
            res = tls_mod.audit_nginx_config(cfg)
            self.assertIn("EDGE-003", _rule_ids(res), f"Failed to flag weak cipher {bad}")

    def test_19_edge003_caddy_weak_cipher(self):
        cf = HARDENED_CADDYFILE.replace("protocols tls1.3", "protocols tls1.3\n        ciphers TLS_RSA_WITH_3DES_EDE_CBC_SHA")
        res = tls_mod.audit_caddyfile(cf)
        self.assertIn("EDGE-003", _rule_ids(res))

    def test_20_edge004_missing_tls13_aead_suites(self):
        cfg = HARDENED_NGINX.replace(
            "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;",
            "ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;",
        )
        res = tls_mod.audit_nginx_config(cfg)
        self.assertIn("EDGE-004", _rule_ids(res))

    def test_21_edge005_weak_curve_nginx_and_caddy(self):
        cfg = HARDENED_NGINX.replace("ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;", "ssl_ecdh_curve secp192r1;")
        self.assertIn("EDGE-005", _rule_ids(tls_mod.audit_nginx_config(cfg)))
        cf = HARDENED_CADDYFILE.replace("curves x25519 secp384r1", "curves secp224r1")
        self.assertIn("EDGE-005", _rule_ids(tls_mod.audit_caddyfile(cf)))

    def test_22_edge006_0rtt_early_data_without_and_with_guard(self):
        cfg_bad = HARDENED_NGINX.replace("ssl_early_data off;", "ssl_early_data on;")
        self.assertIn("EDGE-006", _rule_ids(tls_mod.audit_nginx_config(cfg_bad)))
        cfg_ok = cfg_bad.replace(
            'proxy_set_header Proxy "";',
            'proxy_set_header Proxy "";\n            proxy_set_header Early-Data $ssl_early_data;',
        )
        self.assertNotIn("EDGE-006", _rule_ids(tls_mod.audit_nginx_config(cfg_ok)))

    def test_23_edge007_session_tickets_without_vs_with_key(self):
        cfg_bad = HARDENED_NGINX.replace("ssl_session_tickets off;", "ssl_session_tickets on;")
        self.assertIn("EDGE-007", _rule_ids(tls_mod.audit_nginx_config(cfg_bad)))
        cfg_ok = cfg_bad.replace(
            "ssl_session_tickets on;",
            "ssl_session_tickets on;\n        ssl_session_ticket_key /etc/ssl/ticket.key;",
        )
        self.assertNotIn("EDGE-007", _rule_ids(tls_mod.audit_nginx_config(cfg_ok)))

    def test_24_edge008_ocsp_stapling_nginx_and_caddy(self):
        cfg = HARDENED_NGINX.replace("ssl_stapling_verify on;", "")
        self.assertIn("EDGE-008", _rule_ids(tls_mod.audit_nginx_config(cfg)))
        cf = HARDENED_CADDYFILE.replace("protocols tls1.3", "protocols tls1.3\n        ocsp_stapling off")
        self.assertIn("EDGE-008", _rule_ids(tls_mod.audit_caddyfile(cf)))

    def test_25_edge009_hsts_preload_validation(self):
        # Short max-age
        cfg1 = HARDENED_NGINX.replace("max-age=63072000", "max-age=86400")
        self.assertIn("EDGE-009", _rule_ids(tls_mod.audit_nginx_config(cfg1)))
        # Missing preload
        cfg2 = HARDENED_NGINX.replace("; preload", "")
        self.assertIn("EDGE-009", _rule_ids(tls_mod.audit_nginx_config(cfg2)))
        # Missing always flag
        cfg3 = HARDENED_NGINX.replace('"max-age=63072000; includeSubDomains; preload" always;', '"max-age=63072000; includeSubDomains; preload";')
        self.assertIn("EDGE-009", _rule_ids(tls_mod.audit_nginx_config(cfg3)))

    def test_26_edge010_server_tokens_and_caddy_server_header(self):
        cfg = HARDENED_NGINX.replace("server_tokens off;", "server_tokens on;")
        self.assertIn("EDGE-010", _rule_ids(tls_mod.audit_nginx_config(cfg)))
        cf = HARDENED_CADDYFILE.replace("-Server", "")
        self.assertIn("EDGE-010", _rule_ids(tls_mod.audit_caddyfile(cf)))

    def test_27_edge011_plaintext_http_no_redirect_and_caddy_auto_https_off(self):
        cfg = HARDENED_NGINX.replace("return 301 https://$host$request_uri;", "proxy_pass http://127.0.0.1:8080;")
        self.assertIn("EDGE-011", _rule_ids(tls_mod.audit_nginx_config(cfg)))
        cf = "{\n  auto_https off\n}\n" + HARDENED_CADDYFILE.split("}\n\n", 1)[1]
        self.assertIn("EDGE-011", _rule_ids(tls_mod.audit_caddyfile(cf)))

    def test_28_edge012_xff_and_xrealip_spoofing(self):
        cfg = HARDENED_NGINX.replace(
            "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "proxy_set_header X-Forwarded-For $http_x_forwarded_for;",
        )
        self.assertIn("EDGE-012", _rule_ids(tls_mod.audit_nginx_config(cfg)))
        cfg2 = HARDENED_NGINX.replace(
            "proxy_set_header X-Real-IP $remote_addr;",
            "proxy_set_header X-Real-IP $http_x_real_ip;",
        )
        self.assertIn("EDGE-012", _rule_ids(tls_mod.audit_nginx_config(cfg2)))

    def test_29_edge013_host_header_injection(self):
        cfg = HARDENED_NGINX.replace(
            "proxy_set_header Host app.example.com;",
            "proxy_set_header Host $http_host;\n            proxy_set_header X-Forwarded-Host $http_x_forwarded_host;",
        )
        self.assertIn("EDGE-013", _rule_ids(tls_mod.audit_nginx_config(cfg)))

    def test_30_edge014_request_smuggling_controls(self):
        cfg1 = HARDENED_NGINX.replace("ignore_invalid_headers on;", "ignore_invalid_headers off;")
        self.assertIn("EDGE-014", _rule_ids(tls_mod.audit_nginx_config(cfg1)))
        cfg2 = HARDENED_NGINX.replace("underscores_in_headers off;", "underscores_in_headers on;")
        self.assertIn("EDGE-014", _rule_ids(tls_mod.audit_nginx_config(cfg2)))
        cfg3 = HARDENED_NGINX.replace("proxy_http_version 1.1;", "proxy_http_version 1.0;")
        self.assertIn("EDGE-014", _rule_ids(tls_mod.audit_nginx_config(cfg3)))

    def test_31_edge015_unbounded_body_and_missing_timeouts(self):
        cfg1 = HARDENED_NGINX.replace("client_max_body_size 10m;", "client_max_body_size 0;")
        self.assertIn("EDGE-015", _rule_ids(tls_mod.audit_nginx_config(cfg1)))
        cfg2 = HARDENED_NGINX.replace("client_header_timeout 10s;", "")
        self.assertIn("EDGE-015", _rule_ids(tls_mod.audit_nginx_config(cfg2)))

    def test_32_edge016_remote_plaintext_http_upstream_vs_loopback(self):
        cfg_remote = HARDENED_NGINX.replace("proxy_pass https://backend.internal:8443;", "proxy_pass http://10.20.30.40:8080;")
        self.assertIn("EDGE-016", _rule_ids(tls_mod.audit_nginx_config(cfg_remote)))
        cfg_local = HARDENED_NGINX.replace("proxy_pass https://backend.internal:8443;", "proxy_pass http://127.0.0.1:8080;")
        self.assertNotIn("EDGE-016", _rule_ids(tls_mod.audit_nginx_config(cfg_local)))

    def test_33_edge017_upstream_tls_verify_disabled(self):
        cfg = HARDENED_NGINX.replace("proxy_ssl_verify on;", "proxy_ssl_verify off;")
        self.assertIn("EDGE-017", _rule_ids(tls_mod.audit_nginx_config(cfg)))
        cf = HARDENED_CADDYFILE.replace(
            "header_up X-Real-IP {remote_host}",
            "header_up X-Real-IP {remote_host}\n        transport http {\n            tls_insecure_skip_verify\n        }",
        )
        self.assertIn("EDGE-017", _rule_ids(tls_mod.audit_caddyfile(cf)))

    def test_34_edge018_mtls_optional_no_ca_and_require_mtls(self):
        cfg = HARDENED_NGINX.replace("ssl_session_tickets off;", "ssl_session_tickets off;\n        ssl_verify_client optional_no_ca;")
        self.assertIn("EDGE-018", _rule_ids(tls_mod.audit_nginx_config(cfg)))
        self.assertIn("EDGE-018", _rule_ids(tls_mod.audit_nginx_config(HARDENED_NGINX, require_mtls=True)))
        self.assertIn("EDGE-018", _rule_ids(tls_mod.audit_caddyfile(HARDENED_CADDYFILE, require_mtls=True)))

    def test_35_edge018_incomplete_upstream_mtls_pair(self):
        cfg = HARDENED_NGINX.replace("proxy_ssl_certificate_key /etc/ssl/private/proxy-client.key;", "")
        self.assertIn("EDGE-018", _rule_ids(tls_mod.audit_nginx_config(cfg)))

    def test_36_edge019_nginx_add_header_inheritance_drop(self):
        cfg = HARDENED_NGINX.replace(
            "location / {",
            'location /api/ {\n            add_header X-Custom "1" always;\n            return 200;\n        }\n        location / {',
        )
        res = tls_mod.audit_nginx_config(cfg)
        self.assertIn("EDGE-019", _rule_ids(res))

    def test_37_edge020_httpoxy_and_off_by_slash_alias_traversal(self):
        cfg1 = HARDENED_NGINX.replace('proxy_set_header Proxy "";', "")
        self.assertIn("EDGE-020", _rule_ids(tls_mod.audit_nginx_config(cfg1)))
        cfg2 = HARDENED_NGINX.replace(
            "location / {",
            "location /static {\n            alias /var/www/static/;\n        }\n        location / {",
        )
        res = tls_mod.audit_nginx_config(cfg2)
        self.assertTrue(any(f.rule_id == "EDGE-020" and "alias traversal" in f.message.lower() for f in res))

    def test_38_caddy_xff_spoofing_without_trusted_proxies(self):
        cf = """
        app.example.com {
            tls {
                protocols tls1.3
            }
            request_body {
                max_size 5MB
            }
            header {
                -Server
                Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
                X-Content-Type-Options "nosniff"
                Referrer-Policy "no-referrer"
                Permissions-Policy "camera=()"
            }
            reverse_proxy https://backend.internal:8443 {
                header_up X-Forwarded-For {http.request.header.X-Forwarded-For}
            }
        }
        """
        self.assertIn("EDGE-012", _rule_ids(tls_mod.audit_caddyfile(cf)))

    def test_39_edge_summary_counts(self):
        cfg = "server { listen 443 ssl; ssl_protocols TLSv1; }"
        res = tls_mod.audit_nginx_config(cfg)
        summary = tls_mod.summarize_findings(res)
        self.assertGreater(summary["total"], 0)
        self.assertIn("EDGE-001", summary["rules_triggered"])


# ===========================================================================
# 3. Cryptographic SRI Engine Tests (8 Tests)
# ===========================================================================


class TestSriCryptography(unittest.TestCase):
    def test_40_compute_sri_hash_sha256_sha384_sha512(self):
        data = b"alert('ok');"
        h256 = sri_mod.compute_sri_hash(data, "sha256")
        h384 = sri_mod.compute_sri_hash(data, "sha384")
        h512 = sri_mod.compute_sri_hash(data, "sha512")
        self.assertTrue(h256.startswith("sha256-"))
        self.assertTrue(h384.startswith("sha384-"))
        self.assertTrue(h512.startswith("sha512-"))

    def test_41_compute_sri_hash_rejects_md5_sha1(self):
        with self.assertRaises(ValueError):
            sri_mod.compute_sri_hash(b"data", "md5")
        with self.assertRaises(ValueError):
            sri_mod.compute_sri_hash(b"data", "sha1")

    def test_42_parse_integrity_attribute_with_options_and_multiple_digests(self):
        attr = f"{SAMPLE_JS_SHA384}?ct=application/javascript {sri_mod.compute_sri_hash(SAMPLE_JS_BYTES, 'sha512')}"
        parsed = sri_mod.parse_integrity_attribute(attr)
        self.assertEqual(len(parsed), 2)
        self.assertTrue(all(ok for _, _, ok in parsed))

    def test_43_parse_integrity_detects_malformed_base64_and_wrong_length(self):
        parsed = sri_mod.parse_integrity_attribute("sha384-not_valid_len md5-AAAA")
        self.assertFalse(parsed[0][2])
        self.assertFalse(parsed[1][2])

    def test_44_verify_sri_bytes_exact_match(self):
        ok, detail = sri_mod.verify_sri_bytes(SAMPLE_JS_BYTES, SAMPLE_JS_SHA384)
        self.assertTrue(ok)
        self.assertIn("sha384", detail)

    def test_45_verify_sri_bytes_detects_single_bit_tampering(self):
        tampered = SAMPLE_JS_BYTES[:-1] + b"!"
        ok, detail = sri_mod.verify_sri_bytes(tampered, SAMPLE_JS_SHA384)
        self.assertFalse(ok)
        self.assertIn("mismatch", detail.lower())

    def test_46_verify_sri_strongest_metadata_selection_rule(self):
        # W3C SRI: if both sha256 (valid) and sha512 (wrong) are given, sha512 is strongest -> MUST FAIL
        valid_256 = sri_mod.compute_sri_hash(SAMPLE_JS_BYTES, "sha256")
        wrong_512 = sri_mod.compute_sri_hash(b"different-content", "sha512")
        ok, _ = sri_mod.verify_sri_bytes(SAMPLE_JS_BYTES, f"{valid_256} {wrong_512}")
        self.assertFalse(ok)

    def test_47_generate_sri_manifest_deterministic(self):
        m1 = sri_mod.generate_sri_manifest({"b.js": SAMPLE_JS_BYTES, "a.css": SAMPLE_CSS_BYTES})
        m2 = sri_mod.generate_sri_manifest({"a.css": SAMPLE_CSS_BYTES, "b.js": SAMPLE_JS_BYTES})
        self.assertEqual(list(m1.keys()), ["a.css", "b.js"])
        self.assertEqual(json.dumps(m1), json.dumps(m2))


# ===========================================================================
# 4. HTML, SRI & CSP Level 3 Rules (`SRI-001` – `SRI-020`) (20 Tests)
# ===========================================================================


class TestSriCsp3Auditor(unittest.TestCase):
    def test_48_hardened_html_and_headers_zero_findings(self):
        assets = {
            "app.min.js": SAMPLE_JS_BYTES,
            "theme.min.css": SAMPLE_CSS_BYTES,
        }
        findings = sri_mod.audit_html_and_headers(
            HARDENED_HTML,
            file_path="index.html",
            response_headers=HARDENED_HEADERS,
            local_assets=assets,
            require_isolation_headers=True,
        )
        self.assertEqual(findings, [], f"Unexpected findings: {findings}")

    def test_49_sri001_missing_integrity_on_external_script_and_css(self):
        html = '<script src="https://cdn.example.net/v1.0.0/lib.js" crossorigin="anonymous" referrerpolicy="no-referrer"></script>'
        res = sri_mod.audit_html_and_headers(html, response_headers=HARDENED_HEADERS)
        self.assertIn("SRI-001", _rule_ids(res))

    def test_50_sri002_sha256_only_warning_and_malformed_hash(self):
        h256 = sri_mod.compute_sri_hash(SAMPLE_JS_BYTES, "sha256")
        html1 = f'<script src="https://cdn.example.net/1.0.0/a.js" integrity="{h256}" crossorigin="anonymous" referrerpolicy="no-referrer"></script>'
        res1 = sri_mod.audit_html_and_headers(html1, response_headers=HARDENED_HEADERS)
        self.assertIn("SRI-002", _rule_ids(res1))
        html2 = '<script src="https://cdn.example.net/1.0.0/a.js" integrity="sha384-invalid" crossorigin="anonymous" referrerpolicy="no-referrer"></script>'
        res2 = sri_mod.audit_html_and_headers(html2, response_headers=HARDENED_HEADERS)
        self.assertIn("SRI-002", _rule_ids(res2))

    def test_51_sri003_missing_crossorigin_anonymous(self):
        html = f'<script src="https://cdn.example.net/1.0.0/a.js" integrity="{SAMPLE_JS_SHA384}" referrerpolicy="no-referrer"></script>'
        res = sri_mod.audit_html_and_headers(html, response_headers=HARDENED_HEADERS)
        self.assertIn("SRI-003", _rule_ids(res))

    def test_52_sri004_tampered_local_asset_mismatch(self):
        res = sri_mod.audit_html_and_headers(
            HARDENED_HTML,
            response_headers=HARDENED_HEADERS,
            local_assets={"app.min.js": b"tampered-bundle-bytes"},
        )
        self.assertIn("SRI-004", _rule_ids(res))

    def test_53_sri005_mutable_cdn_polyfill_and_plaintext_http(self):
        for bad_url in (
            "https://cdn.jsdelivr.net/npm/pkg@latest/dist/index.js",
            "https://cdn.polyfill.io/v3/polyfill.min.js",
            "http://cdn.example.net/1.0.0/a.js",
            "//cdn.example.net/1.0.0/a.js",
        ):
            html = f'<script src="{bad_url}" integrity="{SAMPLE_JS_SHA384}" crossorigin="anonymous" referrerpolicy="no-referrer"></script>'
            res = sri_mod.audit_html_and_headers(html, response_headers=HARDENED_HEADERS)
            self.assertIn("SRI-005", _rule_ids(res), f"Expected SRI-005 for {bad_url}")

    def test_54_sri006_missing_referrerpolicy(self):
        html = f'<script src="https://cdn.example.net/1.0.0/a.js" integrity="{SAMPLE_JS_SHA384}" crossorigin="anonymous"></script>'
        res = sri_mod.audit_html_and_headers(html, response_headers=HARDENED_HEADERS)
        self.assertIn("SRI-006", _rule_ids(res))

    def test_55_sri007_inline_script_event_handler_and_js_uri(self):
        html = '<button onclick="doWork()">Go</button><a href="javascript:void(0)">Link</a><script>const x=1;</script>'
        res = sri_mod.audit_html_and_headers(html, response_headers=HARDENED_HEADERS)
        sri7 = [f for f in res if f.rule_id == "SRI-007"]
        self.assertEqual(len(sri7), 3)

    def test_56_sri007_inline_script_authorized_by_csp_hash(self):
        inline_code = "window.__SAFE__ = 42;"
        h384 = sri_mod.compute_sri_hash(inline_code.encode("utf-8"), "sha384")
        csp = HARDENED_CSP.replace(f"'nonce-{STRONG_NONCE}'", f"'{h384}'")
        hdrs = dict(HARDENED_HEADERS, **{"Content-Security-Policy": csp})
        html = f"<script>{inline_code}</script>"
        res = sri_mod.audit_html_and_headers(html, response_headers=hdrs)
        self.assertNotIn("SRI-007", _rule_ids(res))

    def test_57_sri008_missing_csp_or_report_only_only(self):
        res1 = sri_mod.audit_html_and_headers("<p>Hello</p>", response_headers={})
        self.assertIn("SRI-008", _rule_ids(res1))
        res2 = sri_mod.audit_html_and_headers(
            "<p>Hello</p>",
            response_headers={"Content-Security-Policy-Report-Only": HARDENED_CSP},
        )
        self.assertIn("SRI-008", _rule_ids(res2))

    def test_58_sri009_unsafe_inline_detected_vs_strict_dynamic_compat(self):
        bad_csp = "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'"
        self.assertIn("SRI-009", _rule_ids(sri_mod.audit_csp_policy(bad_csp)))
        # With nonce + strict-dynamic, 'unsafe-inline' is ignored by CSP3 browsers as legacy fallback
        compat_csp = HARDENED_CSP.replace("'strict-dynamic'", "'strict-dynamic' 'unsafe-inline'")
        self.assertNotIn("SRI-009", _rule_ids(sri_mod.audit_csp_policy(compat_csp)))

    def test_59_sri010_unsafe_eval_and_wasm_unsafe_eval(self):
        csp1 = HARDENED_CSP.replace("'strict-dynamic'", "'strict-dynamic' 'unsafe-eval'")
        self.assertIn("SRI-010", _rule_ids(sri_mod.audit_csp_policy(csp1)))
        csp2 = HARDENED_CSP.replace("'strict-dynamic'", "'strict-dynamic' 'wasm-unsafe-eval'")
        self.assertIn("SRI-010", _rule_ids(sri_mod.audit_csp_policy(csp2)))

    def test_60_sri011_wildcard_and_data_scheme_in_script_src(self):
        for bad_src in ("*", "data:", "blob:", "*.googleapis.com"):
            csp = f"default-src 'self'; script-src 'self' {bad_src}; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
            self.assertIn("SRI-011", _rule_ids(sri_mod.audit_csp_policy(csp)), f"Expected SRI-011 for {bad_src}")

    def test_61_sri012_missing_strict_dynamic(self):
        csp = f"default-src 'none'; script-src 'nonce-{STRONG_NONCE}' https://app.example.com; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests; require-trusted-types-for 'script'"
        self.assertIn("SRI-012", _rule_ids(sri_mod.audit_csp_policy(csp)))

    def test_62_sri013_weak_and_reused_nonces(self):
        weak_csp = HARDENED_CSP.replace(STRONG_NONCE, "short123")
        self.assertIn("SRI-013", _rule_ids(sri_mod.audit_csp_policy(weak_csp)))
        tracker: set[str] = set()
        first = sri_mod.audit_csp_policy(HARDENED_CSP, seen_nonces=tracker)
        second = sri_mod.audit_csp_policy(HARDENED_CSP, seen_nonces=tracker)
        self.assertNotIn("SRI-013", _rule_ids(first))
        self.assertIn("SRI-013", _rule_ids(second))

    def test_63_sri014_missing_object_src_none(self):
        csp = HARDENED_CSP.replace("object-src 'none'; ", "")
        self.assertIn("SRI-014", _rule_ids(sri_mod.audit_csp_policy(csp)))

    def test_64_sri015_missing_base_uri(self):
        csp = HARDENED_CSP.replace("base-uri 'none'; ", "")
        self.assertIn("SRI-015", _rule_ids(sri_mod.audit_csp_policy(csp)))

    def test_65_sri016_frame_ancestors_missing_wildcard_and_meta_ignored(self):
        csp1 = HARDENED_CSP.replace("frame-ancestors 'none'; ", "")
        self.assertIn("SRI-016", _rule_ids(sri_mod.audit_csp_policy(csp1)))
        csp2 = HARDENED_CSP.replace("frame-ancestors 'none'", "frame-ancestors *")
        self.assertIn("SRI-016", _rule_ids(sri_mod.audit_csp_policy(csp2)))
        meta_html = f'<meta http-equiv="Content-Security-Policy" content="{HARDENED_CSP}">'
        self.assertIn("SRI-016", _rule_ids(sri_mod.audit_html_and_headers(meta_html)))

    def test_66_sri017_and_sri018_trusted_types_and_baseline_directives(self):
        csp1 = HARDENED_CSP.replace("require-trusted-types-for 'script'; ", "")
        self.assertIn("SRI-017", _rule_ids(sri_mod.audit_csp_policy(csp1)))
        csp2 = HARDENED_CSP.replace("upgrade-insecure-requests; ", "")
        self.assertIn("SRI-018", _rule_ids(sri_mod.audit_csp_policy(csp2)))

    def test_67_sri019_and_sri020_syntax_duplicates_and_isolation_headers(self):
        bad_csp = HARDENED_CSP + "; object-src 'self'; plugin-types application/pdf; script-src self"
        res = sri_mod.audit_csp_policy(bad_csp)
        sri19 = [f for f in res if f.rule_id == "SRI-019"]
        self.assertGreaterEqual(len(sri19), 2)
        hdrs_no_iso = {"Content-Security-Policy": HARDENED_CSP}
        res_iso = sri_mod.audit_html_and_headers(HARDENED_HTML, response_headers=hdrs_no_iso, require_isolation_headers=True)
        self.assertIn("SRI-020", _rule_ids(res_iso))


# ===========================================================================
# 5. Unified CI Gate & SARIF 2.1.0 Tests (5 Tests)
# ===========================================================================


class TestUnifiedEdgeCiGate(unittest.TestCase):
    def test_68_sarif_210_schema_and_40_rule_catalog(self):
        sarif = gate.build_sarif_210([])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], gate.SARIF_SCHEMA)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 40)
        rule_ids = {r["id"] for r in rules}
        self.assertIn("EDGE-001", rule_ids)
        self.assertIn("EDGE-020", rule_ids)
        self.assertIn("SRI-001", rule_ids)
        self.assertIn("SRI-020", rule_ids)

    def test_69_cli_exit_0_on_hardened_bundle_with_sarif_and_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            (td / "nginx.conf").write_text(HARDENED_NGINX, encoding="utf-8")
            (td / "Caddyfile").write_text(HARDENED_CADDYFILE, encoding="utf-8")
            (td / "index.html").write_text(HARDENED_HTML, encoding="utf-8")
            (td / "headers.json").write_text(json.dumps(HARDENED_HEADERS), encoding="utf-8")
            assets = td / "assets"
            assets.mkdir()
            (assets / "app.min.js").write_bytes(SAMPLE_JS_BYTES)
            (assets / "theme.min.css").write_bytes(SAMPLE_CSS_BYTES)
            sarif_p = td / "out.sarif.json"
            json_p = td / "out.summary.json"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = gate.run_cli([
                    "--nginx", str(td / "nginx.conf"),
                    "--caddy", str(td / "Caddyfile"),
                    "--html", str(td / "index.html"),
                    "--headers-json", str(td / "headers.json"),
                    "--sri-assets-dir", str(assets),
                    "--require-isolation",
                    "--sarif-out", str(sarif_p),
                    "--json-out", str(json_p),
                ])
            self.assertEqual(rc, 0, f"Expected exit 0, got {rc}: {buf.getvalue()}")
            sarif_data = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["runs"][0]["results"], [])
            json_data = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(json_data["summary"]["status"], "PASS")

    def test_70_cli_exit_1_on_policy_violations_and_sarif_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            (td / "bad.conf").write_text("server { listen 443 ssl; ssl_protocols TLSv1; }", encoding="utf-8")
            (td / "bad.html").write_text('<script src="https://cdn.example.net/app.js"></script>', encoding="utf-8")
            sarif_p = td / "fail.sarif.json"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = gate.run_cli([
                    "--nginx", str(td / "bad.conf"),
                    "--html", str(td / "bad.html"),
                    "--sarif-out", str(sarif_p),
                ])
            self.assertEqual(rc, 1)
            sarif_data = json.loads(sarif_p.read_text(encoding="utf-8"))
            triggered = {r["ruleId"] for r in sarif_data["runs"][0]["results"]}
            self.assertIn("EDGE-001", triggered)
            self.assertIn("SRI-001", triggered)
            self.assertIn("SRI-008", triggered)

    def test_71_cli_fail_on_severity_threshold(self):
        # TLS 1.2 under strict mode triggers MEDIUM EDGE-002 only
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            cfg = HARDENED_NGINX.replace("ssl_protocols TLSv1.3;", "ssl_protocols TLSv1.2 TLSv1.3;")
            (td / "tls12.conf").write_text(cfg, encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_high = gate.run_cli(["--nginx", str(td / "tls12.conf"), "--fail-on", "HIGH"])
                rc_med = gate.run_cli(["--nginx", str(td / "tls12.conf"), "--fail-on", "MEDIUM"])
            self.assertEqual(rc_high, 0)
            self.assertEqual(rc_med, 1)

    def test_72_cli_exit_2_on_usage_or_io_errors(self):
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_no_args = gate.run_cli([])
            rc_missing = gate.run_cli(["--nginx", "/nonexistent/path/edge.conf"])
        self.assertEqual(rc_no_args, 2)
        self.assertEqual(rc_missing, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
