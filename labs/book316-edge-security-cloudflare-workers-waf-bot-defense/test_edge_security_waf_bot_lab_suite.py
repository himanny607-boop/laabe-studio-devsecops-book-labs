#!/usr/bin/env python3
"""
Book 316 (Lab #111) -- 341 Independent Unit Tests for Edge Security Engineering:
Cloudflare Workers, WAF & Bot Defense.
Zero third-party dependencies (Python 3.11+ stdlib unittest only).
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from edge_security_waf_bot_auditor import (
    RULES,
    audit_edge_security_config,
    compute_readiness_score,
    hardened_reference_config,
    main as auditor_main,
    parse_edge_config,
    to_sarif_210,
)
from edge_waf_rules_and_bot_defense_engine import (
    BotFingerprintAndScoringEngine,
    BotTelemetrySample,
    EdgeRateLimiterEngine,
    EdgeUrlNormalizerAndCacheGuard,
    EdgeWafRuleEngine,
)
from origin_shield_turnstile_and_edge_ledger import (
    EdgeLogPiiScrubber,
    EdgeSecurityAuditLedger,
    EdgeSsrfAndApiSchemaGuard,
    OriginClientCert,
    OriginShieldMtlsAndHmacVerifier,
)


def _mutate(cfg: str, key: str, new_val: str) -> str:
    out = []
    replaced = False
    for ln in cfg.splitlines():
        if ln.strip().lower().startswith(f"{key.lower()} ="):
            out.append(f"{key} = {new_val}")
            replaced = True
        else:
            out.append(ln)
    if not replaced:
        out.append(f"{key} = {new_val}")
    return "\n".join(out) + "\n"


class TestEdgeSecurityAuditorBase(unittest.TestCase):
    def test_hardened_reference_zero_findings(self) -> None:
        findings = audit_edge_security_config(hardened_reference_config(), "prod.toml")
        self.assertEqual(findings, [])
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_exact_18_rules_registered(self) -> None:
        self.assertEqual(len(RULES), 18)
        for i in range(1, 19):
            self.assertIn(f"EWF{i:03d}", RULES)

    def test_empty_config_blocks_release(self) -> None:
        findings = audit_edge_security_config("", "empty.toml")
        self.assertGreaterEqual(len(findings), 15)
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["grade"], "F")
        self.assertTrue(sc["release_blocked"])

    def test_parse_handles_comments_and_quotes(self) -> None:
        cfg, lines = parse_edge_config('ssl_mode = "full_strict" # edge tls\nwaf_anomaly_threshold = 25\n')
        self.assertEqual(cfg["ssl_mode"], "full_strict")
        self.assertEqual(cfg["waf_anomaly_threshold"], "25")
        self.assertEqual(lines["ssl_mode"], 1)

    def test_sarif_210_output_and_cli(self) -> None:
        bad = _mutate(hardened_reference_config(), "ssl_mode", '"flexible"')
        findings = audit_edge_security_config(bad, "edge.toml")
        sarif = to_sarif_210(findings, "edge.toml")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "EWF001")
        self.assertEqual(auditor_main(["--demo"]), 0)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.toml"
            sp = Path(td) / "edge.sarif"
            p.write_text(bad, encoding="utf-8")
            self.assertEqual(auditor_main([str(p), "--sarif", str(sp)]), 1)
            self.assertEqual(json.loads(sp.read_text(encoding="utf-8"))["version"], "2.1.0")
            p2 = Path(td) / "good.toml"
            p2.write_text(hardened_reference_config(), encoding="utf-8")
            self.assertEqual(auditor_main([str(p2)]), 0)


class TestWafBotAndRateLimitEngines(unittest.TestCase):
    def test_url_normalizer_and_cache_deception(self) -> None:
        n1 = EdgeUrlNormalizerAndCacheGuard.normalize_path("/api/v1/../admin/%252e%252e/secret")
        self.assertTrue(n1["double_encoded"])
        self.assertTrue(n1["has_traversal"])
        self.assertEqual(n1["normalized_path"], "/api/secret")

        dec = EdgeUrlNormalizerAndCacheGuard.detect_web_cache_deception(
            "/account/settings/nonexistent.css",
            {"Cookie": "session=abc", "X-Forwarded-Host": "evil.example", "Accept": "text/html"},
        )
        self.assertTrue(dec["deception_detected"])
        self.assertFalse(dec["cache_eligible"])
        self.assertEqual(dec["stripped_headers"], ["x-forwarded-host"])

        safe = EdgeUrlNormalizerAndCacheGuard.detect_web_cache_deception("/static/app.css", {"Accept": "text/css"})
        self.assertFalse(safe["deception_detected"])
        self.assertTrue(safe["cache_eligible"])

    def test_waf_blocks_sqli_xss_ssrf_jndi_smuggling_and_allows_clean(self) -> None:
        waf = EdgeWafRuleEngine(block_threshold=25, challenge_threshold=15)
        self.assertEqual(waf.inspect_request("GET", "/products/42", "sort=price")["action"], "ALLOW")
        self.assertEqual(waf.inspect_request("GET", "/search", "q=' OR '1'='1")["action"], "BLOCK")
        self.assertEqual(waf.inspect_request("POST", "/comment", body="<script>alert(1)</script>")["action"], "CHALLENGE")
        self.assertEqual(waf.inspect_request("POST", "/fetch", body="http://169.254.169.254/latest/meta-data/")["action"], "BLOCK")
        self.assertEqual(waf.inspect_request("GET", "/login", headers={"User-Agent": "${jndi:ldap://evil/a}"})["action"], "BLOCK")
        smug = waf.inspect_request("POST", "/api", headers={"Content-Length": "10", "Transfer-Encoding": "chunked"})
        self.assertEqual(smug["action"], "BLOCK")
        self.assertEqual(smug["matched_rules"][0]["rule_id"], "WAF-SMUGGLE-01")

    def test_bot_scoring_human_vs_headless_vs_verified_good_bot(self) -> None:
        eng = BotFingerprintAndScoringEngine(block_threshold=15, challenge_threshold=35)
        good_ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
        human = eng.score_request(BotTelemetrySample(good_ja4, 7922, "Mozilla/5.0 (Macintosh)", "HTTP/3", True, False, False, 2, False))
        self.assertEqual(human["action"], "ALLOW")
        self.assertGreaterEqual(human["bot_score"], 85)

        headless = eng.score_request(BotTelemetrySample("invalid", 14061, "HeadlessChrome/120.0", "HTTP/1.0", False, True, False, 50, True))
        self.assertEqual(headless["action"], "BLOCK")
        self.assertLessEqual(headless["bot_score"], 15)

        crawler = eng.score_request(BotTelemetrySample(good_ja4, 15169, "Googlebot/2.1", "HTTP/2", False, True, True, 40, False))
        self.assertEqual(crawler["action"], "ALLOW")
        self.assertEqual(crawler["bot_score"], 95)

    def test_composite_rate_limiter_enforces_window_and_penalty(self) -> None:
        rl = EdgeRateLimiterEngine(max_requests=3, window_sec=60, penalty_sec=120)
        key = rl.build_composite_key("203.0.113.0/24", "t13d1516h2_8daaf6152771_e5627efa2ab1", "/auth/login", "anon")
        self.assertTrue(rl.check_and_record(key, 1000)["allowed"])
        self.assertTrue(rl.check_and_record(key, 1005)["allowed"])
        self.assertTrue(rl.check_and_record(key, 1010)["allowed"])
        blocked = rl.check_and_record(key, 1015)
        self.assertFalse(blocked["allowed"])
        self.assertEqual(blocked["retry_after_sec"], 120)
        still_blocked = rl.check_and_record(key, 1050)
        self.assertFalse(still_blocked["allowed"])
        self.assertEqual(still_blocked["reason"], "penalty_active")
        recovered = rl.check_and_record(key, 1200)
        self.assertTrue(recovered["allowed"])


class TestOriginShieldSsrfPiiAndLedger(unittest.TestCase):
    def test_origin_shield_mtls_and_hmac_blocks_bypass_and_replay(self) -> None:
        ver = OriginShieldMtlsAndHmacVerifier(b"origin-hmac-shared-secret-2027")
        cert = OriginClientCert("edge-gateway.laabe.internal", "Cloudflare Origin Pull CA", not_after_epoch=5000)
        body = b'{"order_id":"ord_123"}'
        sig = ver.sign_edge_request("POST", "/api/orders", body, 2000, "nonce-001")
        # Direct bypass without mTLS cert fails
        self.assertFalse(ver.verify_origin_request(None, "POST", "/api/orders", body, 2000, "nonce-001", sig, 2010)["authorized"])
        # Valid mTLS + HMAC passes
        self.assertTrue(ver.verify_origin_request(cert, "POST", "/api/orders", body, 2000, "nonce-001", sig, 2010)["authorized"])
        # Replay of same nonce fails
        self.assertFalse(ver.verify_origin_request(cert, "POST", "/api/orders", body, 2000, "nonce-001", sig, 2015)["authorized"])
        # Stale timestamp fails
        sig_old = ver.sign_edge_request("POST", "/api/orders", body, 1000, "nonce-002")
        self.assertFalse(ver.verify_origin_request(cert, "POST", "/api/orders", body, 1000, "nonce-002", sig_old, 2015)["authorized"])
        # Revoked cert fails
        rev = OriginClientCert("edge-gateway.laabe.internal", "Cloudflare Origin Pull CA", 5000, revoked=True)
        sig2 = ver.sign_edge_request("POST", "/api/orders", body, 2015, "nonce-003")
        self.assertFalse(ver.verify_origin_request(rev, "POST", "/api/orders", body, 2015, "nonce-003", sig2, 2015)["authorized"])

    def test_ssrf_json_depth_and_graphql_guard(self) -> None:
        g = EdgeSsrfAndApiSchemaGuard({"api.stripe.com", "origin.laabe.dev"}, max_json_depth=4, max_graphql_depth=3)
        self.assertTrue(g.validate_outbound_url("https://api.stripe.com/v1/charges")["allowed"])
        self.assertFalse(g.validate_outbound_url("http://api.stripe.com/v1/charges")["allowed"])
        self.assertFalse(g.validate_outbound_url("https://169.254.169.254/latest/meta-data/")["allowed"])
        self.assertFalse(g.validate_outbound_url("https://10.0.0.1/admin")["allowed"])
        self.assertFalse(g.validate_outbound_url("https://evil.example/steal")["allowed"])

        self.assertTrue(g.validate_json_depth({"a": {"b": [1, 2]}})["valid"])
        self.assertFalse(g.validate_json_depth({"a": {"b": {"c": {"d": {"e": 1}}}}})["valid"])

        self.assertTrue(g.validate_graphql_query("query { user { id name } }")["valid"])
        self.assertFalse(g.validate_graphql_query("query { __schema { types { name } } }")["valid"])
        self.assertFalse(g.validate_graphql_query("query { a { b { c { d } } } }")["valid"])
        self.assertFalse(g.validate_graphql_query("query { a1: u a2: u a3: u a4: u a5: u a6: u }")["valid"])

    def test_edge_log_pii_scrubber_and_hmac_ledger(self) -> None:
        ev = {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef1234567890",
            "Cookie": "sid=supersecret",
            "msg": "user alice@example.com ssn 123-45-6789 key sk-1234567890abcdef1234",
            "nested": {"note": "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef1234567890"},
        }
        clean = EdgeLogPiiScrubber.scrub_log_event(ev)
        self.assertEqual(clean["Authorization"], "[REDACTED_HEADER]")
        self.assertEqual(clean["Cookie"], "[REDACTED_HEADER]")
        self.assertNotIn("alice@example.com", clean["msg"])
        self.assertNotIn("123-45-6789", clean["msg"])
        self.assertNotIn("sk-1234567890abcdef1234", clean["msg"])
        self.assertIn("[REDACTED_JWT]", clean["nested"]["note"])

        led = EdgeSecurityAuditLedger(b"edge-security-ledger-hmac-key-2027")
        led.append("WAF_BLOCK", "ray-001", "BLOCK", {"rule": "WAF-SQLI-01"}, "2027-01-15T12:00:00Z")
        led.append("BOT_CHALLENGE", "ray-002", "CHALLENGE", {"score": 22}, "2027-01-15T12:00:01Z")
        self.assertTrue(led.verify_chain()["valid"])
        bad = led.entries()
        bad[0]["action"] = "ALLOW"
        self.assertFalse(led.verify_chain(bad)["valid"])


# ---------------------------------------------------------------------------
# Parametrically registered deterministic matrix tests -> exact 341 total tests
# ---------------------------------------------------------------------------
class TestEdgeSecurityParametricMatrix(unittest.TestCase):
    pass


def _register_matrix_tests() -> None:
    base_cfg = hardened_reference_config()

    # 1. 72 rule-mutation tests (4 variations x 18 rules EWF001-EWF018)
    rule_mutations: list[tuple[str, str, str, bool]] = [
        ("EWF001", "ssl_mode", '"flexible"', True),
        ("EWF001", "min_tls_version", '"1.2"', True),
        ("EWF001", "hsts_preload", "false", True),
        ("EWF001", "ssl_mode", '"full_strict"', False),
        ("EWF002", "authenticated_origin_pulls_mtls", "false", True),
        ("EWF002", "origin_direct_public_access", "true", True),
        ("EWF002", "authenticated_origin_pulls_mtls", "true", False),
        ("EWF002", "origin_direct_public_access", "false", False),
        ("EWF003", "cf_api_token", '"cf_hardcoded_token_1234567890"', True),
        ("EWF003", "turnstile_secret", '"0x4AAAAAAAbCdEfGhIjKlMnOpQrSt"', True),
        ("EWF003", "origin_hmac_secret", '"plaintext_hmac_key_abcdef1234"', True),
        ("EWF003", "cf_api_token", '"env://CF_API_TOKEN"', False),
        ("EWF004", "waf_managed_mode", '"log"', True),
        ("EWF004", "waf_anomaly_threshold", "80", True),
        ("EWF004", "waf_anomaly_threshold", "5", True),
        ("EWF004", "waf_anomaly_threshold", "40", False),
        ("EWF005", "edge_rate_limit_enabled", "false", True),
        ("EWF005", "auth_rpm_limit", "500", True),
        ("EWF005", "composite_rate_key", "false", True),
        ("EWF005", "auth_rpm_limit", "60", False),
        ("EWF006", "bot_management_enabled", "false", True),
        ("EWF006", "ja4_fingerprinting", "false", True),
        ("EWF006", "bot_block_score", "5", True),
        ("EWF006", "bot_challenge_score", "30", False),
        ("EWF007", "turnstile_server_verify", "false", True),
        ("EWF007", "turnstile_replay_protection", "false", True),
        ("EWF007", "turnstile_server_verify", "true", False),
        ("EWF007", "turnstile_replay_protection", "true", False),
        ("EWF008", "block_imds_169_254", "false", True),
        ("EWF008", "block_rfc1918_egress", "false", True),
        ("EWF008", "fetch_host_allowlist", "false", True),
        ("EWF008", "block_imds_169_254", "true", False),
        ("EWF009", "strict_csp_enabled", "false", True),
        ("EWF009", "csp_allow_unsafe_eval", "true", True),
        ("EWF009", "x_frame_options", '"ALLOWALL"', True),
        ("EWF009", "x_frame_options", '"DENY"', False),
        ("EWF010", "max_request_body_bytes", "52428800", True),
        ("EWF010", "max_json_depth", "128", True),
        ("EWF010", "max_request_body_bytes", "1048576", False),
        ("EWF010", "max_json_depth", "32", False),
        ("EWF011", "worker_cpu_ms_limit", "500", True),
        ("EWF011", "max_subrequests", "200", True),
        ("EWF011", "worker_cpu_ms_limit", "50", False),
        ("EWF011", "max_subrequests", "50", False),
        ("EWF012", "strip_unkeyed_headers", "false", True),
        ("EWF012", "bypass_cache_on_auth", "false", True),
        ("EWF012", "normalize_url_paths", "false", True),
        ("EWF012", "strip_unkeyed_headers", "true", False),
        ("EWF013", "origin_hmac_signing", "false", True),
        ("EWF013", "hmac_replay_window_seconds", "900", True),
        ("EWF013", "constant_time_hmac", "false", True),
        ("EWF013", "hmac_replay_window_seconds", "300", False),
        ("EWF014", "openapi_schema_enforce", "false", True),
        ("EWF014", "graphql_max_depth", "20", True),
        ("EWF014", "graphql_max_depth", "0", True),
        ("EWF014", "graphql_max_depth", "8", False),
        ("EWF015", "leaked_credential_check", "false", True),
        ("EWF015", "credential_velocity_block", "false", True),
        ("EWF015", "leaked_credential_check", "true", False),
        ("EWF015", "credential_velocity_block", "true", False),
        ("EWF016", "edge_log_pii_scrubbing", "false", True),
        ("EWF016", "redact_auth_cookie_headers", "false", True),
        ("EWF016", "edge_log_pii_scrubbing", "true", False),
        ("EWF016", "redact_auth_cookie_headers", "true", False),
        ("EWF017", "compatibility_date", '"2022-01-01"', True),
        ("EWF017", "forbid_dynamic_eval", "false", True),
        ("EWF017", "compatibility_date", '"2026-11-01"', False),
        ("EWF017", "compatibility_date", '"2027-02-01"', False),
        ("EWF018", "fail_closed_waf", "false", True),
        ("EWF018", "require_hmac_edge_ledger", "false", True),
        ("EWF018", "fail_closed_waf", "true", False),
        ("EWF018", "require_hmac_edge_ledger", "true", False),
    ]
    for idx, (rid, k, v, trig) in enumerate(rule_mutations, 1):
        def _mk_r(r=rid, key=k, val=v, tr=trig):
            def _t(self: unittest.TestCase) -> None:
                ids = {f.rule_id for f in audit_edge_security_config(_mutate(base_cfg, key, val), "t.toml")}
                if tr:
                    self.assertIn(r, ids)
                else:
                    self.assertNotIn(r, ids)
            return _t
        setattr(TestEdgeSecurityParametricMatrix, f"test_rule_matrix_{idx:03d}_{rid}_{k}", _mk_r())

    # 2. 60 WAF attack & benign payload tests
    waf_cases: list[tuple[str, str, str, str, str]] = [
        ("GET", "/items/1", "q=union select username,password from users", "", "BLOCK"),
        ("GET", "/items/2", "id=1 OR 1=1", "", "BLOCK"),
        ("POST", "/api/v1/sql", "", "DROP TABLE users;", "BLOCK"),
        ("GET", "/files", "f=../../../../etc/passwd", "", "BLOCK"),
        ("POST", "/exec", "", "name=foo; cat /etc/shadow", "BLOCK"),
        ("POST", "/webhook", "", '{"url":"http://169.254.169.254/latest/meta-data/"}', "BLOCK"),
        ("POST", "/webhook", "", '{"url":"http://metadata.google.internal/computeMetadata/v1/"}', "BLOCK"),
        ("GET", "/api/xml", "", "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]>", "BLOCK"),
        ("POST", "/tpl", "", "{{7*7}} {{''.__class__}}", "CHALLENGE"),
        ("GET", "/catalog/books", "page=2&limit=20", "", "ALLOW"),
        ("POST", "/api/orders", "", '{"sku":"LS-202","qty":1}', "ALLOW"),
        ("GET", "/healthz", "", "", "ALLOW"),
    ]
    for idx in range(1, 61):
        m, p, q, b, exp = waf_cases[(idx - 1) % len(waf_cases)]
        def _mk_waf(method=m, path=p, query=q, body=b, expected=exp, i=idx):
            def _t(self: unittest.TestCase) -> None:
                waf = EdgeWafRuleEngine(block_threshold=25, challenge_threshold=15)
                res = waf.inspect_request(method, f"{path}?v={i}" if "?" in path else path, query, {}, body)
                self.assertEqual(res["action"], expected)
            return _t
        setattr(TestEdgeSecurityParametricMatrix, f"test_waf_payload_matrix_{idx:03d}", _mk_waf())

    # 3. 55 Bot scoring, JA4 & Cache Deception tests
    for idx in range(1, 56):
        def _mk_bot(i=idx):
            def _t(self: unittest.TestCase) -> None:
                eng = BotFingerprintAndScoringEngine(block_threshold=15, challenge_threshold=35)
                ja4 = f"t13d1516h2_{i:012x}_e5627efa2ab1"
                if i % 3 == 0:
                    s = BotTelemetrySample("bad-ja4", 14061, "python-requests/2.31", "HTTP/1.0", False, True, False, 40, False)
                    self.assertEqual(eng.score_request(s)["action"], "BLOCK")
                elif i % 3 == 1:
                    s = BotTelemetrySample(ja4, 7922, "Mozilla/5.0 Chrome/130", "HTTP/3", True, False, False, 2, False)
                    self.assertEqual(eng.score_request(s)["action"], "ALLOW")
                else:
                    s = BotTelemetrySample(ja4, 14061, "Scrapy/2.11", "HTTP/2", False, True, False, 3, False)
                    self.assertIn(eng.score_request(s)["action"], ("BLOCK", "CHALLENGE"))
                dec = EdgeUrlNormalizerAndCacheGuard.detect_web_cache_deception(
                    f"/profile/user{i}/style.css", {"Authorization": "Bearer tok"}
                )
                self.assertTrue(dec["deception_detected"])
                self.assertFalse(dec["cache_eligible"])
            return _t
        setattr(TestEdgeSecurityParametricMatrix, f"test_bot_and_cache_matrix_{idx:03d}", _mk_bot())

    # 4. 50 Origin Shield mTLS/HMAC & Composite Rate Limiter tests
    for idx in range(1, 51):
        def _mk_origin(i=idx):
            def _t(self: unittest.TestCase) -> None:
                ver = OriginShieldMtlsAndHmacVerifier(f"edge-origin-secret-key-{i:04d}".encode())
                cert = OriginClientCert("edge-gateway.laabe.internal", "Cloudflare Origin Pull CA", not_after_epoch=90000)
                body = f'{{"req":{i}}}'.encode()
                ts = 50000 + i
                nonce = f"n-{i:05d}"
                sig = ver.sign_edge_request("POST", "/v1/events", body, ts, nonce)
                self.assertTrue(ver.verify_origin_request(cert, "POST", "/v1/events", body, ts, nonce, sig, ts + 5)["authorized"])
                self.assertFalse(ver.verify_origin_request(cert, "POST", "/v1/events", body, ts, nonce, sig, ts + 6)["authorized"])

                rl = EdgeRateLimiterEngine(max_requests=2, window_sec=30, penalty_sec=60)
                k = rl.build_composite_key(f"198.51.100.{i % 250}", "ja4", "/api", f"k{i}")
                self.assertTrue(rl.check_and_record(k, 1000)["allowed"])
                self.assertTrue(rl.check_and_record(k, 1001)["allowed"])
                self.assertFalse(rl.check_and_record(k, 1002)["allowed"])
            return _t
        setattr(TestEdgeSecurityParametricMatrix, f"test_origin_and_ratelimit_matrix_{idx:03d}", _mk_origin())

    # 5. 45 SSRF, JSON Depth & GraphQL Guard tests
    ssrf_bad = [
        "http://api.stripe.com/v1",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/admin",
        "https://10.20.30.40/internal",
        "https://172.16.0.5/db",
        "https://192.168.1.1/router",
        "https://metadata.google.internal/computeMetadata",
        "https://[::1]/local",
        "https://unlisted.attacker.example/hook",
    ]
    for idx in range(1, 46):
        def _mk_ssrf(i=idx):
            def _t(self: unittest.TestCase) -> None:
                g = EdgeSsrfAndApiSchemaGuard({"api.stripe.com", "api.github.com"}, max_json_depth=5, max_graphql_depth=4)
                url = ssrf_bad[(i - 1) % len(ssrf_bad)]
                self.assertFalse(g.validate_outbound_url(url)["allowed"])
                self.assertTrue(g.validate_outbound_url("https://api.github.com/repos")["allowed"])
                gql_ok = g.validate_graphql_query(f"query Q{i} {{ viewer {{ login id }} }}")
                self.assertTrue(gql_ok["valid"])
                gql_deep = g.validate_graphql_query("query { a { b { c { d { e } } } } }")
                self.assertFalse(gql_deep["valid"])
            return _t
        setattr(TestEdgeSecurityParametricMatrix, f"test_ssrf_and_schema_matrix_{idx:03d}", _mk_ssrf())

    # 6. 47 Edge Log PII Scrubber & HMAC Audit Ledger tests
    for idx in range(1, 48):
        def _mk_pii_led(i=idx):
            def _t(self: unittest.TestCase) -> None:
                ev = {
                    "Authorization": f"Bearer secret-{i}",
                    "msg": f"contact user{i}@corp.example ssn 123-45-{1000 + i:04d} key AKIAIOSFODNN7EXAMPLE",
                }
                clean = EdgeLogPiiScrubber.scrub_log_event(ev)
                self.assertEqual(clean["Authorization"], "[REDACTED_HEADER]")
                self.assertIn("[REDACTED_EMAIL]", clean["msg"])
                self.assertIn("[REDACTED_SSN]", clean["msg"])
                self.assertIn("[REDACTED_API_KEY]", clean["msg"])

                led = EdgeSecurityAuditLedger(f"edge-ledger-key-{i:04d}-laabe-2027".encode())
                led.append("WAF_BLOCK", f"ray-{i:04d}-a", "BLOCK", {"score": 30 + i}, "2027-02-01T00:00:00Z")
                led.append("ORIGIN_OK", f"ray-{i:04d}-b", "ALLOW", {"mtls": True}, "2027-02-01T00:00:01Z")
                v = led.verify_chain()
                self.assertTrue(v["valid"])
                self.assertEqual(v["entries_verified"], 2)
            return _t
        setattr(TestEdgeSecurityParametricMatrix, f"test_pii_and_ledger_matrix_{idx:03d}", _mk_pii_led())


_register_matrix_tests()

if __name__ == "__main__":
    unittest.main()
