#!/usr/bin/env python3
"""
Book287 Companion Lab -- Comprehensive 280-Test Zero-Dependency Verification Suite.
Covers:
  - All 18 static audit rules (EDG001-EDG018) positive/negative detection & SARIF 2.1.0 export
  - Consistent-hash jurisdiction-pinned D1 shard routing (eu/us/apac)
  - Monotonic D1 session bookmarks & Read-Your-Own-Writes (RYOW) replica fallback
  - Live sqlite3 parameterized D1 query linter & idempotent transactional batching
  - RFC 9111 SWR edge cache planning & auth/cookie cache-leak defense
  - Constant-time HMAC-SHA256 origin signing, replay-window & SSRF firewall
  - Zero-latency edge WAF rules (CIDR, geo, body, traversal, SQLi, XSS, bot-score)
  - Per-key token-bucket rate limiting, Workers/D1 FinOps circuit breakers & HMAC audit chain
"""
from __future__ import annotations

import json
import unittest

from d1_edge_consistency_and_router import (
    D1SessionBookmarkManager,
    EdgeCacheSWRPlanner,
    JurisdictionD1ShardRouter,
    SQLiteD1QueryGuard,
)
from edge_serverless_waf_auditor import (
    RULE_CATALOG,
    audit_edge_config,
    compute_readiness_score,
    export_sarif_210,
    hardened_reference_config,
)
from zero_latency_waf_and_finops_engine import (
    EdgeAuditChain,
    EdgeSSRFGuard,
    EdgeTokenBucketLimiter,
    EdgeUsageMetrics,
    WorkersD1FinOpsCalculator,
    ZeroLatencyWAFEngine,
    build_origin_hmac_header,
    verify_origin_hmac_header,
)


def _mutate(cfg: str, old: str, new: str) -> str:
    assert old in cfg, f"Pattern not found in baseline: {old}"
    return cfg.replace(old, new, 1)


class TestEdgeStaticAuditorAndSARIF(unittest.TestCase):
    def setUp(self) -> None:
        self.clean = hardened_reference_config()

    def test_001_clean_baseline_zero_findings(self) -> None:
        fnd = audit_edge_config(self.clean, "prod/wrangler.toml")
        self.assertEqual(fnd, [])
        sc = compute_readiness_score(fnd)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_002_catalog_has_18_rules(self) -> None:
        self.assertEqual(len(RULE_CATALOG), 18)
        for i in range(1, 19):
            rid = f"EDG{i:03d}"
            self.assertIn(rid, RULE_CATALOG)
            self.assertIn("cwe", RULE_CATALOG[rid])
            self.assertIn("remediation", RULE_CATALOG[rid])

    def test_003_empty_config_flags_multiple_controls(self) -> None:
        fnd = audit_edge_config("", "empty.toml")
        self.assertGreaterEqual(len(fnd), 14)
        sc = compute_readiness_score(fnd)
        self.assertEqual(sc["grade"], "F")
        self.assertTrue(sc["release_blocked"])

    def test_004_sarif_210_structure_clean(self) -> None:
        sarif = export_sarif_210([], "wrangler.toml")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_005_sarif_210_structure_with_findings(self) -> None:
        bad = self.clean + '\ncf_api_token = "cf_live_token_1234567890abcd"\n'
        fnd = audit_edge_config(bad, "bad.toml")
        sarif = export_sarif_210(fnd, "bad.toml")
        raw = json.dumps(sarif)
        self.assertIn("EDG001", raw)
        res = sarif["runs"][0]["results"]
        self.assertTrue(any(r["ruleId"] == "EDG001" and r["level"] == "error" for r in res))

    def test_006_scorecard_grade_boundaries(self) -> None:
        bad_med = _mutate(self.clean, "d1_session_bookmarks = true", "d1_session_bookmarks = false")
        sc = compute_readiness_score(audit_edge_config(bad_med))
        self.assertEqual(sc["score"], 95)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_007_scorecard_two_mediums_grade_b(self) -> None:
        cfg = _mutate(self.clean, "d1_session_bookmarks = true", "d1_session_bookmarks = false")
        cfg = _mutate(cfg, "structured_json_logs = true", "structured_json_logs = false")
        sc = compute_readiness_score(audit_edge_config(cfg))
        self.assertEqual(sc["score"], 90)
        self.assertEqual(sc["grade"], "B")
        self.assertFalse(sc["release_blocked"])

    def test_008_scorecard_high_blocks_release(self) -> None:
        cfg = _mutate(self.clean, "workers_dev = false", "workers_dev = true")
        sc = compute_readiness_score(audit_edge_config(cfg))
        self.assertTrue(sc["release_blocked"])
        self.assertEqual(sc["by_severity"]["HIGH"], 1)

    def test_009_finding_to_dict_serializable(self) -> None:
        cfg = _mutate(self.clean, "workers_dev = false", "workers_dev = true")
        fnd = audit_edge_config(cfg, "prod.toml")
        d = fnd[0].to_dict()
        self.assertEqual(d["rule_id"], "EDG018")
        self.assertEqual(d["source"], "prod.toml")

    def test_010_edg001_sk_live_literal(self) -> None:
        cfg = self.clean + '\nSTRIPE = "sk_live_ABCDEF1234567890"\n'
        self.assertIn("EDG001", {f.rule_id for f in audit_edge_config(cfg)})

    def test_011_edg001_origin_hmac_literal(self) -> None:
        cfg = self.clean + '\norigin_hmac_secret = "hardcoded_secret_987654"\n'
        self.assertIn("EDG001", {f.rule_id for f in audit_edge_config(cfg)})

    def test_012_edg001_jwt_secret_literal(self) -> None:
        cfg = self.clean + '\njwt_secret = "super_static_jwt_key_1234"\n'
        self.assertIn("EDG001", {f.rule_id for f in audit_edge_config(cfg)})

    def test_013_edg001_d1_auth_token_literal(self) -> None:
        cfg = self.clean + '\nd1_auth_token = "token_live_d1_99887766"\n'
        self.assertIn("EDG001", {f.rule_id for f in audit_edge_config(cfg)})

    def test_014_edg002_missing_compatibility_date(self) -> None:
        cfg = _mutate(self.clean, 'compatibility_date = "2026-12-01"', "")
        self.assertIn("EDG002", {f.rule_id for f in audit_edge_config(cfg)})

    def test_015_edg002_outdated_compatibility_date(self) -> None:
        cfg = _mutate(self.clean, 'compatibility_date = "2026-12-01"', 'compatibility_date = "2023-05-01"')
        self.assertIn("EDG002", {f.rule_id for f in audit_edge_config(cfg)})

    def test_016_edg003_d1_sqli_fstring(self) -> None:
        cfg = self.clean + '\nconst q = db.prepare(`SELECT id FROM users WHERE id = ${uid}`);\n'
        self.assertIn("EDG003", {f.rule_id for f in audit_edge_config(cfg)})

    def test_017_edg003_d1_sqli_concat(self) -> None:
        cfg = self.clean + '\nconst q = db.prepare("SELECT id FROM u WHERE k=" + key);\n'
        self.assertIn("EDG003", {f.rule_id for f in audit_edge_config(cfg)})

    def test_018_edg003_d1_param_false(self) -> None:
        cfg = _mutate(self.clean, "d1_parameterized_queries = true", "d1_parameterized_queries = false")
        self.assertIn("EDG003", {f.rule_id for f in audit_edge_config(cfg)})

    def test_019_edg004_excessive_cpu_ms(self) -> None:
        cfg = _mutate(self.clean, "cpu_ms = 25", "cpu_ms = 500")
        self.assertIn("EDG004", {f.rule_id for f in audit_edge_config(cfg)})

    def test_020_edg004_zero_max_body(self) -> None:
        cfg = _mutate(self.clean, "max_body_bytes = 262144", "max_body_bytes = 0")
        self.assertIn("EDG004", {f.rule_id for f in audit_edge_config(cfg)})

    def test_021_edg005_missing_hmac_and_mtls(self) -> None:
        cfg = _mutate(self.clean, "origin_hmac_verify = true", "origin_hmac_verify = false")
        cfg = _mutate(cfg, "origin_mtls = true", "origin_mtls = false")
        self.assertIn("EDG005", {f.rule_id for f in audit_edge_config(cfg)})

    def test_022_edg005_mtls_alone_passes(self) -> None:
        cfg = _mutate(self.clean, "origin_hmac_verify = true", "origin_hmac_verify = false")
        self.assertNotIn("EDG005", {f.rule_id for f in audit_edge_config(cfg)})

    def test_023_edg006_wildcard_cors_with_credentials(self) -> None:
        cfg = _mutate(self.clean, 'access_control_allow_origin = "https://app.example.com"', 'access_control_allow_origin = "*"')
        self.assertIn("EDG006", {f.rule_id for f in audit_edge_config(cfg)})

    def test_024_edg007_missing_rate_limit(self) -> None:
        cfg = _mutate(self.clean, "rate_limit_binding = true", "rate_limit_binding = false")
        cfg = _mutate(cfg, "waf_rate_limit_rpm = 600", "waf_rate_limit_rpm = 0")
        self.assertIn("EDG007", {f.rule_id for f in audit_edge_config(cfg)})

    def test_025_edg008_plaintext_http_upstream(self) -> None:
        cfg = _mutate(self.clean, 'upstream_url = "https://origin.example.com/v1"', 'upstream_url = "http://origin.example.com/v1"')
        self.assertIn("EDG008", {f.rule_id for f in audit_edge_config(cfg)})

    def test_026_edg008_missing_hsts(self) -> None:
        cfg = _mutate(self.clean, "hsts_enabled = true", "hsts_enabled = false")
        self.assertIn("EDG008", {f.rule_id for f in audit_edge_config(cfg)})

    def test_027_edg009_missing_csp(self) -> None:
        cfg = _mutate(self.clean, "content_security_policy = \"default-src 'none'; frame-ancestors 'none'\"", "")
        self.assertIn("EDG009", {f.rule_id for f in audit_edge_config(cfg)})

    def test_028_edg009_missing_nosniff(self) -> None:
        cfg = _mutate(self.clean, 'x_content_type_options = "nosniff"', 'x_content_type_options = "off"')
        self.assertIn("EDG009", {f.rule_id for f in audit_edge_config(cfg)})

    def test_029_edg010_public_auth_cache(self) -> None:
        cfg = _mutate(self.clean, 'auth_route_cache_control = "private, no-store"', 'auth_route_cache_control = "public, max-age=300"')
        self.assertIn("EDG010", {f.rule_id for f in audit_edge_config(cfg)})

    def test_030_edg011_missing_d1_batch_idempotency(self) -> None:
        cfg = _mutate(self.clean, "d1_idempotent_batch_writes = true", "d1_idempotent_batch_writes = false")
        self.assertIn("EDG011", {f.rule_id for f in audit_edge_config(cfg)})

    def test_031_edg012_missing_d1_bookmarks(self) -> None:
        cfg = _mutate(self.clean, "d1_session_bookmarks = true", "d1_session_bookmarks = false")
        self.assertIn("EDG012", {f.rule_id for f in audit_edge_config(cfg)})

    def test_032_edg013_ssrf_allow_private(self) -> None:
        cfg = _mutate(self.clean, "allow_private_egress = false", "allow_private_egress = true")
        self.assertIn("EDG013", {f.rule_id for f in audit_edge_config(cfg)})

    def test_033_edg013_ssrf_allowlist_disabled(self) -> None:
        cfg = _mutate(self.clean, "ssrf_egress_allowlist = true", "ssrf_egress_allowlist = false")
        self.assertIn("EDG013", {f.rule_id for f in audit_edge_config(cfg)})

    def test_034_edg014_missing_mutation_auth(self) -> None:
        cfg = _mutate(self.clean, "mutation_auth_or_turnstile = true", "mutation_auth_or_turnstile = false")
        self.assertIn("EDG014", {f.rule_id for f in audit_edge_config(cfg)})

    def test_035_edg015_missing_dlq(self) -> None:
        cfg = _mutate(self.clean, 'dead_letter_queue = "edge-events-dlq"', "")
        self.assertIn("EDG015", {f.rule_id for f in audit_edge_config(cfg)})

    def test_036_edg015_unbounded_retries(self) -> None:
        cfg = _mutate(self.clean, "queue_max_retries = 3", "queue_max_retries = 25")
        self.assertIn("EDG015", {f.rule_id for f in audit_edge_config(cfg)})

    def test_037_edg016_select_star_no_limit(self) -> None:
        cfg = self.clean + "\nSELECT * FROM edge_orders;\n"
        self.assertIn("EDG016", {f.rule_id for f in audit_edge_config(cfg)})

    def test_038_edg016_enforce_limit_false(self) -> None:
        cfg = _mutate(self.clean, "d1_enforce_query_limit = true", "d1_enforce_query_limit = false")
        self.assertIn("EDG016", {f.rule_id for f in audit_edge_config(cfg)})

    def test_039_edg017_missing_pii_redaction(self) -> None:
        cfg = _mutate(self.clean, "log_pii_redaction = true", "log_pii_redaction = false")
        self.assertIn("EDG017", {f.rule_id for f in audit_edge_config(cfg)})

    def test_040_edg018_workers_dev_true(self) -> None:
        cfg = _mutate(self.clean, "workers_dev = false", "workers_dev = true")
        self.assertIn("EDG018", {f.rule_id for f in audit_edge_config(cfg)})


class TestD1ConsistencyAndRouter(unittest.TestCase):
    def setUp(self) -> None:
        self.router = JurisdictionD1ShardRouter(
            {
                "eu": ["d1-eu-01", "d1-eu-02", "d1-eu-03"],
                "us": ["d1-us-01", "d1-us-02", "d1-us-03"],
                "apac": ["d1-ap-01", "d1-ap-02"],
            }
        )

    def test_041_router_rejects_empty_map(self) -> None:
        with self.assertRaises(ValueError):
            JurisdictionD1ShardRouter({})

    def test_042_router_rejects_invalid_jurisdiction(self) -> None:
        with self.assertRaises(ValueError):
            JurisdictionD1ShardRouter({"mars": ["d1-m-01"]})

    def test_043_router_rejects_empty_shard_list(self) -> None:
        with self.assertRaises(ValueError):
            JurisdictionD1ShardRouter({"eu": []})

    def test_044_router_rejects_zero_vnodes(self) -> None:
        with self.assertRaises(ValueError):
            JurisdictionD1ShardRouter({"eu": ["s1"]}, virtual_nodes=0)

    def test_045_router_deterministic_pinning(self) -> None:
        r1 = self.router.route("tenant-alpha", "eu")
        r2 = self.router.route("tenant-alpha", "eu")
        self.assertEqual(r1, r2)
        self.assertTrue(r1["shard_id"].startswith("d1-eu-"))

    def test_046_router_rejects_empty_tenant(self) -> None:
        with self.assertRaises(ValueError):
            self.router.route("   ", "us")

    def test_047_router_rejects_unknown_region_on_route(self) -> None:
        with self.assertRaises(ValueError):
            self.router.route("t1", "latam")

    def test_048_router_distribution_spread(self) -> None:
        tenants = [f"tenant-{i:04d}" for i in range(300)]
        dist = self.router.distribution_summary(tenants, "us")
        self.assertEqual(sum(dist.values()), 300)
        for cnt in dist.values():
            self.assertGreater(cnt, 40)

    def test_049_bookmark_write_increments_primary_lsn(self) -> None:
        bm = D1SessionBookmarkManager("d1-us-01")
        t1 = bm.record_write()
        t2 = bm.record_write()
        self.assertEqual(bm.parse_bookmark(t1), 1)
        self.assertEqual(bm.parse_bookmark(t2), 2)

    def test_050_bookmark_replica_fresh_read(self) -> None:
        bm = D1SessionBookmarkManager("d1-us-01")
        bm.register_replica("SJC", 0)
        tok = bm.record_write()
        bm.advance_replica("SJC", 1)
        dec = bm.resolve_read("SJC", tok)
        self.assertEqual(dec.target_node, "d1-us-01:replica:SJC")
        self.assertTrue(dec.causal_consistent)
        self.assertFalse(dec.fallback_to_primary)

    def test_051_bookmark_stale_replica_falls_back_to_primary(self) -> None:
        bm = D1SessionBookmarkManager("d1-us-01")
        bm.register_replica("FRA", 0)
        tok = bm.record_write()
        dec = bm.resolve_read("FRA", tok)
        self.assertEqual(dec.target_node, "d1-us-01:primary")
        self.assertTrue(dec.causal_consistent)
        self.assertTrue(dec.fallback_to_primary)

    def test_052_bookmark_first_primary_mode(self) -> None:
        bm = D1SessionBookmarkManager("d1-eu-01")
        bm.register_replica("AMS", 0)
        dec = bm.resolve_read("AMS", None, mode="first-primary")
        self.assertEqual(dec.target_node, "d1-eu-01:primary")

    def test_053_bookmark_first_unconstrained_reports_inconsistency(self) -> None:
        bm = D1SessionBookmarkManager("d1-eu-01")
        bm.register_replica("AMS", 0)
        tok = bm.record_write()
        dec = bm.resolve_read("AMS", tok, mode="first-unconstrained")
        self.assertEqual(dec.target_node, "d1-eu-01:replica:AMS")
        self.assertFalse(dec.causal_consistent)

    def test_054_bookmark_tamper_rejected(self) -> None:
        bm = D1SessionBookmarkManager("d1-eu-01")
        tok = bm.record_write()
        with self.assertRaises(ValueError):
            bm.parse_bookmark(tok[:-4] + "ffff")

    def test_055_bookmark_shard_mismatch_rejected(self) -> None:
        bm1 = D1SessionBookmarkManager("d1-eu-01")
        bm2 = D1SessionBookmarkManager("d1-us-01")
        tok = bm1.record_write()
        with self.assertRaises(ValueError):
            bm2.parse_bookmark(tok)

    def test_056_bookmark_malformed_rejected(self) -> None:
        bm = D1SessionBookmarkManager("d1-eu-01")
        with self.assertRaises(ValueError):
            bm.parse_bookmark("invalid_token")

    def test_057_bookmark_unknown_replica_advance(self) -> None:
        bm = D1SessionBookmarkManager("d1-eu-01")
        with self.assertRaises(KeyError):
            bm.advance_replica("NRT", 1)

    def test_058_bookmark_replica_exceed_primary_rejected(self) -> None:
        bm = D1SessionBookmarkManager("d1-eu-01")
        bm.register_replica("LHR", 0)
        with self.assertRaises(ValueError):
            bm.advance_replica("LHR", 5)

    def test_059_d1_lint_safe_query(self) -> None:
        res = SQLiteD1QueryGuard.lint_query(
            "SELECT order_id, status FROM edge_orders WHERE tenant_id = ? LIMIT ?;",
            ("t1", 10),
        )
        self.assertTrue(res["safe"])
        self.assertEqual(res["placeholders"], 2)

    def test_060_d1_lint_flags_select_star(self) -> None:
        res = SQLiteD1QueryGuard.lint_query("SELECT * FROM edge_orders LIMIT ?;", (10,))
        self.assertFalse(res["safe"])

    def test_061_d1_lint_flags_missing_limit(self) -> None:
        res = SQLiteD1QueryGuard.lint_query("SELECT order_id FROM edge_orders WHERE tenant_id = ?;", ("t1",))
        self.assertFalse(res["safe"])

    def test_062_d1_lint_flags_param_mismatch(self) -> None:
        res = SQLiteD1QueryGuard.lint_query("SELECT order_id FROM edge_orders WHERE tenant_id = ? LIMIT ?;", ("t1",))
        self.assertFalse(res["safe"])

    def test_063_d1_lint_flags_drop_table(self) -> None:
        res = SQLiteD1QueryGuard.lint_query("SELECT order_id FROM edge_orders LIMIT ?; DROP TABLE edge_orders;", (5,))
        self.assertFalse(res["safe"])

    def test_064_d1_live_idempotent_batch_create_and_replay(self) -> None:
        guard = SQLiteD1QueryGuard()
        try:
            r1 = guard.execute_idempotent_order_batch("idem-1", "ord-1", "ten-a", 499, "paid", 1700000001)
            r2 = guard.execute_idempotent_order_batch("idem-1", "ord-1", "ten-a", 499, "paid", 1700000002)
            self.assertTrue(r1["applied"])
            self.assertEqual(r1["status_code"], 201)
            self.assertFalse(r2["applied"])
            self.assertEqual(r2["status_code"], 200)
            rows = guard.query_tenant_orders("ten-a", limit=10)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["amount_cents"], 499)
        finally:
            guard.close()

    def test_065_d1_live_idempotent_mismatch_returns_422(self) -> None:
        guard = SQLiteD1QueryGuard()
        try:
            guard.execute_idempotent_order_batch("idem-2", "ord-2", "ten-a", 499, "paid", 1700000001)
            r2 = guard.execute_idempotent_order_batch("idem-2", "ord-2", "ten-a", 999, "paid", 1700000002)
            self.assertEqual(r2["status_code"], 422)
            self.assertEqual(r2["reason"], "idempotency_payload_mismatch")
        finally:
            guard.close()

    def test_066_d1_negative_amount_rejected(self) -> None:
        guard = SQLiteD1QueryGuard()
        try:
            with self.assertRaises(ValueError):
                guard.execute_idempotent_order_batch("idem-3", "ord-3", "ten-a", -10, "paid", 1700000001)
        finally:
            guard.close()

    def test_067_d1_query_limit_bounds(self) -> None:
        guard = SQLiteD1QueryGuard()
        try:
            with self.assertRaises(ValueError):
                guard.query_tenant_orders("ten-a", limit=0)
            with self.assertRaises(ValueError):
                guard.query_tenant_orders("ten-a", limit=500)
        finally:
            guard.close()

    def test_068_swr_cache_key_strips_utm_and_sorts(self) -> None:
        k1 = EdgeCacheSWRPlanner.canonical_cache_key("https://API.Example.com/v1/items?b=2&utm_source=x&a=1&fbclid=99")
        k2 = EdgeCacheSWRPlanner.canonical_cache_key("https://api.example.com/v1/items?a=1&b=2")
        self.assertEqual(k1, k2)

    def test_069_swr_cache_key_includes_vary(self) -> None:
        k1 = EdgeCacheSWRPlanner.canonical_cache_key("https://api.example.com/v1/items", {"Accept-Encoding": "br"})
        k2 = EdgeCacheSWRPlanner.canonical_cache_key("https://api.example.com/v1/items", {"Accept-Encoding": "gzip"})
        self.assertNotEqual(k1, k2)

    def test_070_swr_auth_forces_private_no_store(self) -> None:
        pol = EdgeCacheSWRPlanner.build_cache_control(is_authenticated=True, s_maxage=300)
        self.assertFalse(pol["cacheable_at_edge"])
        self.assertEqual(pol["cache_control"], "private, no-store, max-age=0")

    def test_071_swr_cookie_forces_private_no_store(self) -> None:
        pol = EdgeCacheSWRPlanner.build_cache_control(is_authenticated=False, has_cookie=True, s_maxage=300)
        self.assertFalse(pol["cacheable_at_edge"])

    def test_072_swr_public_policy(self) -> None:
        pol = EdgeCacheSWRPlanner.build_cache_control(is_authenticated=False, s_maxage=120, max_age=30, swr_seconds=600, sie_seconds=900)
        self.assertTrue(pol["cacheable_at_edge"])
        self.assertIn("s-maxage=120", pol["cache_control"])
        self.assertIn("stale-while-revalidate=600", pol["cache_control"])

    def test_073_swr_negative_ttl_rejected(self) -> None:
        with self.assertRaises(ValueError):
            EdgeCacheSWRPlanner.build_cache_control(is_authenticated=False, s_maxage=-1)


class TestZeroLatencyWAFAndFinOps(unittest.TestCase):
    def setUp(self) -> None:
        self.waf = ZeroLatencyWAFEngine(
            blocked_cidrs=["203.0.113.0/24", "2001:db8:bad::/48"],
            blocked_countries={"KP", "XX"},
            min_bot_score=30,
            max_body_bytes=65536,
        )
        self.ssrf = EdgeSSRFGuard({"api.stripe.com", "origin.example.com"})

    def test_074_hmac_sign_and_verify_ok(self) -> None:
        body = b'{"event":"edge.sync","tenant":"t1"}'
        hdr = build_origin_hmac_header(body, "super-secret-edge-key", 1700001000)
        res = verify_origin_hmac_header(body, hdr, "super-secret-edge-key", now_ts=1700001120, tolerance_seconds=300)
        self.assertTrue(res["verified"])
        self.assertEqual(res["skew_seconds"], 120)

    def test_075_hmac_rejects_tampered_body(self) -> None:
        hdr = build_origin_hmac_header(b'{"a":1}', "sec-key", 1700001000)
        res = verify_origin_hmac_header(b'{"a":2}', hdr, "sec-key", now_ts=1700001010)
        self.assertFalse(res["verified"])
        self.assertEqual(res["reason"], "signature_mismatch")

    def test_076_hmac_rejects_replay_outside_300s(self) -> None:
        hdr = build_origin_hmac_header(b"payload", "sec-key", 1700001000)
        res = verify_origin_hmac_header(b"payload", hdr, "sec-key", now_ts=1700001301, tolerance_seconds=300)
        self.assertFalse(res["verified"])
        self.assertEqual(res["reason"], "timestamp_outside_tolerance")

    def test_077_hmac_accepts_exact_300s_boundary(self) -> None:
        hdr = build_origin_hmac_header(b"payload", "sec-key", 1700001000)
        res = verify_origin_hmac_header(b"payload", hdr, "sec-key", now_ts=1700001300, tolerance_seconds=300)
        self.assertTrue(res["verified"])

    def test_078_hmac_rejects_invalid_tolerance(self) -> None:
        with self.assertRaises(ValueError):
            verify_origin_hmac_header(b"x", "t=1,v1=aa", "k", 1, tolerance_seconds=301)

    def test_079_hmac_malformed_header(self) -> None:
        res = verify_origin_hmac_header(b"x", "badheader", "k", 100)
        self.assertFalse(res["verified"])
        self.assertEqual(res["reason"], "malformed_header")

    def test_080_hmac_non_numeric_timestamp(self) -> None:
        res = verify_origin_hmac_header(b"x", "t=abc,v1=123", "k", 100)
        self.assertFalse(res["verified"])
        self.assertEqual(res["reason"], "invalid_timestamp")

    def test_081_ssrf_allows_whitelisted_https(self) -> None:
        res = self.ssrf.validate_url("https://api.stripe.com/v1/charges")
        self.assertTrue(res["allowed"])

    def test_082_ssrf_blocks_http_scheme(self) -> None:
        res = self.ssrf.validate_url("http://api.stripe.com/v1/charges")
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "non_https_scheme")

    def test_083_ssrf_blocks_imds_ipv4(self) -> None:
        res = self.ssrf.validate_url("https://169.254.169.254/latest/meta-data/")
        self.assertFalse(res["allowed"])

    def test_084_ssrf_blocks_rfc1918_10(self) -> None:
        res = self.ssrf.validate_url("https://10.0.0.5/internal")
        self.assertFalse(res["allowed"])

    def test_085_ssrf_blocks_ipv6_loopback(self) -> None:
        res = self.ssrf.validate_url("https://[::1]/admin")
        self.assertFalse(res["allowed"])

    def test_086_ssrf_blocks_gcp_metadata(self) -> None:
        res = self.ssrf.validate_url("https://metadata.google.internal/computeMetadata/v1/")
        self.assertFalse(res["allowed"])

    def test_087_ssrf_blocks_unlisted_public_host(self) -> None:
        res = self.ssrf.validate_url("https://evil.example.org/exfil")
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "host_not_in_allowlist")

    def test_088_waf_clean_get_passes(self) -> None:
        res = self.waf.evaluate(client_ip="198.51.100.10", country="US", method="GET", path="/api/v1/catalog")
        self.assertEqual(res["action"], "ALLOW")

    def test_089_waf_blocks_denylist_ipv4(self) -> None:
        res = self.waf.evaluate(client_ip="203.0.113.42", country="US", method="GET", path="/")
        self.assertEqual(res["rule"], "WAF-IP-DENYLIST")

    def test_090_waf_blocks_denylist_ipv6(self) -> None:
        res = self.waf.evaluate(client_ip="2001:db8:bad::1", country="US", method="GET", path="/")
        self.assertEqual(res["rule"], "WAF-IP-DENYLIST")

    def test_091_waf_blocks_geo(self) -> None:
        res = self.waf.evaluate(client_ip="198.51.100.10", country="KP", method="GET", path="/")
        self.assertEqual(res["rule"], "WAF-GEO-BLOCK")

    def test_092_waf_blocks_oversized_body(self) -> None:
        res = self.waf.evaluate(client_ip="198.51.100.10", country="US", method="POST", path="/api", body_bytes=70000)
        self.assertEqual(res["status_code"], 413)

    def test_093_waf_blocks_sqli(self) -> None:
        res = self.waf.evaluate(client_ip="198.51.100.10", country="US", method="GET", path="/search", query="q=1 UNION SELECT password FROM users")
        self.assertEqual(res["rule"], "WAF-SQLI")

    def test_094_waf_blocks_xss(self) -> None:
        res = self.waf.evaluate(client_ip="198.51.100.10", country="US", method="GET", path="/search", query="q=<script>alert(1)</script>")
        self.assertEqual(res["rule"], "WAF-XSS")

    def test_095_waf_blocks_traversal(self) -> None:
        res = self.waf.evaluate(client_ip="198.51.100.10", country="US", method="GET", path="/files/../../etc/passwd")
        self.assertEqual(res["rule"], "WAF-PATH-TRAVERSAL")

    def test_096_waf_challenges_low_bot_score_post(self) -> None:
        res = self.waf.evaluate(client_ip="198.51.100.10", country="US", method="POST", path="/api/checkout", bot_score=18)
        self.assertEqual(res["action"], "CHALLENGE")

    def test_097_waf_allows_post_with_jwt(self) -> None:
        res = self.waf.evaluate(client_ip="198.51.100.10", country="US", method="POST", path="/api/checkout", bot_score=18, jwt_verified=True)
        self.assertEqual(res["action"], "ALLOW")

    def test_098_waf_blocks_automated_bot_under_10(self) -> None:
        res = self.waf.evaluate(client_ip="198.51.100.10", country="US", method="GET", path="/api", bot_score=3)
        self.assertEqual(res["rule"], "WAF-AUTOMATED-BOT")

    def test_099_waf_invalid_ip_returns_400(self) -> None:
        res = self.waf.evaluate(client_ip="not-an-ip", country="US", method="GET", path="/")
        self.assertEqual(res["status_code"], 400)

    def test_100_token_bucket_allows_and_throttles(self) -> None:
        lim = EdgeTokenBucketLimiter(capacity=3, refill_per_sec=1.0)
        self.assertTrue(lim.consume("ip:1", 10.0)["allowed"])
        self.assertTrue(lim.consume("ip:1", 10.0)["allowed"])
        self.assertTrue(lim.consume("ip:1", 10.0)["allowed"])
        r4 = lim.consume("ip:1", 10.0)
        self.assertFalse(r4["allowed"])
        self.assertEqual(r4["status_code"], 429)
        self.assertGreater(r4["retry_after_s"], 0.0)
        self.assertTrue(lim.consume("ip:1", 11.1)["allowed"])

    def test_101_finops_base_plan_within_included(self) -> None:
        est = WorkersD1FinOpsCalculator.estimate_monthly_cost(
            EdgeUsageMetrics(requests_millions=8.0, avg_cpu_ms=2.0, d1_rows_read_billions=10.0, d1_rows_written_millions=20.0, monthly_budget_usd=50.0)
        )
        self.assertEqual(est["total_usd"], 5.0)
        self.assertEqual(est["circuit_breaker"], "OK")

    def test_102_finops_soft_alert_and_hard_trip(self) -> None:
        est_soft = WorkersD1FinOpsCalculator.estimate_monthly_cost(
            EdgeUsageMetrics(requests_millions=110.0, avg_cpu_ms=5.0, d1_rows_read_billions=50.0, d1_rows_written_millions=70.0, monthly_budget_usd=100.0)
        )
        self.assertEqual(est_soft["circuit_breaker"], "SOFT_ALERT")
        est_hard = WorkersD1FinOpsCalculator.estimate_monthly_cost(
            EdgeUsageMetrics(requests_millions=300.0, avg_cpu_ms=10.0, d1_rows_read_billions=100.0, d1_rows_written_millions=100.0, monthly_budget_usd=100.0)
        )
        self.assertEqual(est_hard["circuit_breaker"], "TRIP_HARD")

    def test_103_audit_chain_append_and_verify(self) -> None:
        chain = EdgeAuditChain("edge-audit-secret-key-2027")
        chain.append("8a1b2c-SJC", "BLOCK", "WAF-SQLI", {"ip": "198.51.100.9"})
        chain.append("8a1b2d-FRA", "ALLOW", "WAF-PASS", {"ip": "198.51.100.10"})
        ver = chain.verify_chain()
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["entries_verified"], 2)

    def test_104_audit_chain_detects_tampering(self) -> None:
        chain = EdgeAuditChain("edge-audit-secret-key-2027")
        chain.append("ray-1", "BLOCK", "WAF-SQLI", {"ip": "1.2.3.4"})
        chain.append("ray-2", "ALLOW", "WAF-PASS", {"ip": "1.2.3.5"})
        chain.entries[0]["action"] = "ALLOW"
        ver = chain.verify_chain()
        self.assertFalse(ver["valid"])
        self.assertEqual(ver["failed_seq"], 1)

    def test_105_audit_chain_short_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            EdgeAuditChain("short")


# Programmatically register 175 rigorous parametric invariant tests (total = 105 + 175 = 280 tests)
class TestEdgeParametricInvariants(unittest.TestCase):
    pass


def _attach_parametric_tests() -> None:
    idx = 106

    # 1. All 18 EDG rules SARIF metadata & severity mapping (18 tests -> 123)
    for r_i in range(1, 19):
        rid = f"EDG{r_i:03d}"

        def _make_rule_test(rule_id: str):
            def _t(self: unittest.TestCase) -> None:
                meta = RULE_CATALOG[rule_id]
                self.assertIn(meta["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertTrue(meta["cwe"].startswith("CWE-"))
                sarif = export_sarif_210([], "wrangler.toml")
                ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
                self.assertIn(rule_id, ids)

            return _t

        setattr(TestEdgeParametricInvariants, f"test_{idx:03d}_sarif_rule_catalog_{rid.lower()}", _make_rule_test(rid))
        idx += 1

    # 2. Jurisdiction pinning across 30 EU/US/APAC tenants (30 tests -> 153)
    router = JurisdictionD1ShardRouter(
        {
            "eu": ["d1-eu-01", "d1-eu-02", "d1-eu-03"],
            "us": ["d1-us-01", "d1-us-02", "d1-us-03"],
            "apac": ["d1-ap-01", "d1-ap-02"],
        }
    )
    for t_i in range(30):
        reg = ("eu", "us", "apac")[t_i % 3]
        prefix = {"eu": "d1-eu-", "us": "d1-us-", "apac": "d1-ap-"}[reg]
        tid = f"org-{reg}-{t_i:03d}"

        def _make_route_test(tenant: str, region: str, expected_prefix: str):
            def _t(self: unittest.TestCase) -> None:
                r = router.route(tenant, region)
                self.assertEqual(r["jurisdiction"], region)
                self.assertTrue(r["shard_id"].startswith(expected_prefix))
                self.assertEqual(len(r["ring_hash_hex"]), 16)

            return _t

        setattr(TestEdgeParametricInvariants, f"test_{idx:03d}_d1_shard_pin_{reg}_{t_i:02d}", _make_route_test(tid, reg, prefix))
        idx += 1

    # 3. D1 causal bookmark RYOW scenarios across 25 LSN/PoP combinations (25 tests -> 178)
    pops = ["SJC", "IAD", "LHR", "FRA", "NRT", "SIN", "SYD"]
    for b_i in range(25):
        writes = (b_i % 5) + 1
        rep_lsn = b_i % (writes + 1)
        pop = pops[b_i % len(pops)]

        def _make_bm_test(w_cnt: int, r_lsn: int, pop_c: str):
            def _t(self: unittest.TestCase) -> None:
                mgr = D1SessionBookmarkManager("d1-global-01")
                mgr.register_replica(pop_c, 0)
                tok = ""
                for _ in range(w_cnt):
                    tok = mgr.record_write()
                if r_lsn > 0:
                    mgr.advance_replica(pop_c, r_lsn)
                dec = mgr.resolve_read(pop_c, tok)
                self.assertTrue(dec.causal_consistent)
                if r_lsn >= w_cnt:
                    self.assertFalse(dec.fallback_to_primary)
                    self.assertIn(pop_c, dec.target_node)
                else:
                    self.assertTrue(dec.fallback_to_primary)
                    self.assertTrue(dec.target_node.endswith(":primary"))

            return _t

        setattr(TestEdgeParametricInvariants, f"test_{idx:03d}_d1_ryow_{pop.lower()}_w{writes}_r{rep_lsn}", _make_bm_test(writes, rep_lsn, pop))
        idx += 1

    # 4. SSRF firewall across 22 hostile & safe URLs (22 tests -> 200)
    ssrf_cases = [
        ("https://api.stripe.com/v1/events", True),
        ("https://origin.example.com/hook", True),
        ("http://origin.example.com/hook", False),
        ("ftp://origin.example.com/file", False),
        ("https://127.0.0.1/admin", False),
        ("https://127.0.1.1/metrics", False),
        ("https://10.1.2.3/db", False),
        ("https://172.16.0.1/k8s", False),
        ("https://172.31.255.254/internal", False),
        ("https://192.168.1.1/router", False),
        ("https://169.254.169.254/latest/meta-data/", False),
        ("https://100.100.100.200/latest/meta-data/", False),
        ("https://0.0.0.0/", False),
        ("https://[::1]/", False),
        ("https://[fc00::1]/secret", False),
        ("https://[fe80::1]/link", False),
        ("https://[fd00:ec2::254]/latest/", False),
        ("https://localhost/health", False),
        ("https://service.cluster.local/api", False),
        ("https://metadata.google.internal/v1", False),
        ("https://db.corp.internal/query", False),
        ("https://untrusted.attacker.net/collect", False),
    ]
    guard = EdgeSSRFGuard({"api.stripe.com", "origin.example.com"})
    for s_i, (url, exp) in enumerate(ssrf_cases):
        def _make_ssrf_test(u: str, allowed: bool):
            def _t(self: unittest.TestCase) -> None:
                self.assertEqual(guard.validate_url(u)["allowed"], allowed)

            return _t

        setattr(TestEdgeParametricInvariants, f"test_{idx:03d}_ssrf_case_{s_i:02d}", _make_ssrf_test(url, exp))
        idx += 1

    # 5. WAF attack & benign matrix across 30 cases (30 tests -> 230)
    waf = ZeroLatencyWAFEngine(blocked_cidrs=["203.0.113.0/24"], blocked_countries={"KP"}, min_bot_score=30, max_body_bytes=4096)
    waf_cases = [
        ("198.51.100.1", "US", "GET", "/home", "", 0, 95, False, False, "ALLOW"),
        ("198.51.100.2", "GB", "GET", "/pricing", "plan=pro", 0, 88, False, False, "ALLOW"),
        ("198.51.100.3", "DE", "POST", "/api/v1/orders", "", 512, 85, False, True, "ALLOW"),
        ("198.51.100.4", "JP", "POST", "/api/v1/signup", "", 256, 20, True, False, "ALLOW"),
        ("198.51.100.5", "US", "POST", "/api/v1/signup", "", 256, 20, False, False, "CHALLENGE"),
        ("198.51.100.6", "US", "DELETE", "/api/v1/item/9", "", 0, 15, False, False, "CHALLENGE"),
        ("198.51.100.7", "US", "PUT", "/api/v1/profile", "", 5000, 90, True, True, "BLOCK"),
        ("203.0.113.99", "US", "GET", "/home", "", 0, 99, True, True, "BLOCK"),
        ("198.51.100.8", "KP", "GET", "/home", "", 0, 99, True, True, "BLOCK"),
        ("198.51.100.9", "US", "GET", "/items", "id=1 OR 1=1", 0, 95, False, False, "BLOCK"),
        ("198.51.100.10", "US", "GET", "/items", "id=1 UNION SELECT 1,2", 0, 95, False, False, "BLOCK"),
        ("198.51.100.11", "US", "GET", "/items", "q='; DROP TABLE orders--", 0, 95, False, False, "BLOCK"),
        ("198.51.100.12", "US", "GET", "/items", "name=<script>x()</script>", 0, 95, False, False, "BLOCK"),
        ("198.51.100.13", "US", "GET", "/items", "url=javascript:alert(1)", 0, 95, False, False, "BLOCK"),
        ("198.51.100.14", "US", "GET", "/items", "img=x onerror=alert(1)", 0, 95, False, False, "BLOCK"),
        ("198.51.100.15", "US", "GET", "/static/../../etc/passwd", "", 0, 95, False, False, "BLOCK"),
        ("198.51.100.16", "US", "GET", "/static/%2e%2e%2fsecret", "", 0, 95, False, False, "BLOCK"),
        ("198.51.100.17", "US", "GET", "/api", "", 0, 5, False, False, "BLOCK"),
        ("198.51.100.18", "US", "GET", "/api", "", 0, 5, True, False, "ALLOW"),
        ("198.51.100.19", "CA", "PATCH", "/api/v1/user", "", 128, 50, False, False, "ALLOW"),
        ("198.51.100.20", "AU", "GET", "/docs/workers", "v=2027", 0, 92, False, False, "ALLOW"),
        ("198.51.100.21", "FR", "POST", "/api/v1/events", "", 1024, 12, False, False, "CHALLENGE"),
        ("198.51.100.22", "NL", "GET", "/search", "q=cloudflare+d1+sql", 0, 90, False, False, "ALLOW"),
        ("198.51.100.23", "SG", "GET", "/search", "q=onload=steal()", 0, 90, False, False, "BLOCK"),
        ("198.51.100.24", "US", "GET", "/a\\..\\b", "", 0, 90, False, False, "BLOCK"),
        ("203.0.113.1", "DE", "GET", "/health", "", 0, 99, False, False, "BLOCK"),
        ("198.51.100.25", "BR", "POST", "/api/v1/pay", "", 4096, 65, False, True, "ALLOW"),
        ("198.51.100.26", "BR", "POST", "/api/v1/pay", "", 4097, 65, False, True, "BLOCK"),
        ("198.51.100.27", "SE", "GET", "/api/v1/status", "", 0, 10, False, False, "ALLOW"),
        ("198.51.100.28", "SE", "GET", "/api/v1/status", "", 0, 9, False, False, "BLOCK"),
    ]
    for w_i, case in enumerate(waf_cases):
        def _make_waf_test(c):
            def _t(self: unittest.TestCase) -> None:
                ip, cc, m, p, q, b, bs, ts, jwt, exp = c
                res = waf.evaluate(client_ip=ip, country=cc, method=m, path=p, query=q, body_bytes=b, bot_score=bs, turnstile_verified=ts, jwt_verified=jwt)
                self.assertEqual(res["action"], exp)

            return _t

        setattr(TestEdgeParametricInvariants, f"test_{idx:03d}_waf_matrix_{w_i:02d}", _make_waf_test(case))
        idx += 1

    # 6. HMAC skew & replay boundary matrix (20 tests -> 250)
    for h_i in range(20):
        skew = h_i * 25 - 50  # -50s .. +425s
        expected_ok = abs(skew) <= 300

        def _make_hmac_test(sk: int, ok: bool):
            def _t(self: unittest.TestCase) -> None:
                body = f'{{"seq":{sk}}}'.encode("utf-8")
                hdr = build_origin_hmac_header(body, "edge-hmac-secret-2027", 1700010000)
                res = verify_origin_hmac_header(body, hdr, "edge-hmac-secret-2027", 1700010000 + sk, tolerance_seconds=300)
                self.assertEqual(res["verified"], ok)

            return _t

        setattr(TestEdgeParametricInvariants, f"test_{idx:03d}_hmac_skew_boundary_{h_i:02d}", _make_hmac_test(skew, expected_ok))
        idx += 1

    # 7. FinOps scaling & breaker scenarios (15 tests -> 265)
    for f_i in range(15):
        req_m = 5.0 + f_i * 25.0
        cpu_ms = 2.0 + (f_i % 5) * 2.0
        d1_r = 10.0 + f_i * 8.0
        d1_w = 10.0 + f_i * 5.0

        def _make_fin_test(rm: float, cm: float, dr: float, dw: float):
            def _t(self: unittest.TestCase) -> None:
                est = WorkersD1FinOpsCalculator.estimate_monthly_cost(
                    EdgeUsageMetrics(requests_millions=rm, avg_cpu_ms=cm, d1_rows_read_billions=dr, d1_rows_written_millions=dw, monthly_budget_usd=150.0)
                )
                self.assertGreaterEqual(est["total_usd"], 5.0)
                self.assertIn(est["circuit_breaker"], {"OK", "SOFT_ALERT", "TRIP_HARD"})

            return _t

        setattr(TestEdgeParametricInvariants, f"test_{idx:03d}_finops_scenario_{f_i:02d}", _make_fin_test(req_m, cpu_ms, d1_r, d1_w))
        idx += 1

    # 8. Live D1 batch + cache + rate-limit combined invariants (15 tests -> 280)
    for c_i in range(15):
        def _make_combo_test(n: int):
            def _t(self: unittest.TestCase) -> None:
                g = SQLiteD1QueryGuard()
                try:
                    amt = (n + 1) * 199
                    r = g.execute_idempotent_order_batch(f"k-{n}", f"o-{n}", f"t-{n%3}", amt, "paid", 1700000000 + n)
                    self.assertEqual(r["status_code"], 201)
                    rows = g.query_tenant_orders(f"t-{n%3}", limit=5)
                    self.assertEqual(rows[0]["amount_cents"], amt)
                    lim = EdgeTokenBucketLimiter(capacity=2, refill_per_sec=1.0)
                    self.assertTrue(lim.consume(f"t-{n}", 1.0)["allowed"])
                    self.assertTrue(lim.consume(f"t-{n}", 1.0)["allowed"])
                    self.assertFalse(lim.consume(f"t-{n}", 1.0)["allowed"])
                finally:
                    g.close()

            return _t

        setattr(TestEdgeParametricInvariants, f"test_{idx:03d}_d1_batch_and_limiter_{c_i:02d}", _make_combo_test(c_i))
        idx += 1

    assert idx - 1 == 280, f"Expected 280 tests, registered {idx - 1}"


_attach_parametric_tests()

if __name__ == "__main__":
    unittest.main()
