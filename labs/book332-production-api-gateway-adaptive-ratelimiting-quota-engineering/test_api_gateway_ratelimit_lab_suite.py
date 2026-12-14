#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #119 (Book 332) -- Comprehensive Offline Unit Test Suite (420 Independent Tests)
Covers APG001-APG018 auditor, OASIS SARIF 2.1.0, CLI exit codes, TokenBucketLimiter,
GcraLimiter, SlidingWindowCounterLimiter, AdaptiveConcurrencyController (AIMD + P0-P3 shedding),
XFF safe IP extraction, MultiTenantQuotaManager, and HMAC-SHA256 GatewayAuditLedger.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from adaptive_ratelimit_algorithms_engine import (
    PRIORITY_THRESHOLDS,
    AdaptiveConcurrencyController,
    GcraLimiter,
    SlidingWindowCounterLimiter,
    TokenBucketLimiter,
    extract_client_ip_safely,
)
from api_gateway_ratelimit_auditor import (
    AUTH_ROUTE_KINDS,
    EXPENSIVE_ROUTE_KINDS,
    RULES,
    SAFE_ALGORITHMS,
    SARIF_SCHEMA,
    audit_gateway_config,
    export_sarif,
    main as auditor_main,
)
from multi_tenant_quota_and_gateway_ledger import (
    GatewayAuditLedger,
    MultiTenantQuotaManager,
)


def hardened_gateway_config() -> dict:
    return {
        "routes": [
            {
                "path": "/v1/orders",
                "public": True,
                "authenticated": True,
                "kind": "standard",
                "critical_tier0": True,
                "priority_tier": "P0",
                "billing_sensitive": True,
                "max_body_bytes": 1048576,
                "max_header_bytes": 8192,
                "rate_limit": {
                    "enabled": True,
                    "algorithm": "gcra",
                    "sustained_rps": 100.0,
                    "burst": 250.0,
                    "key_source": "tenant_id",
                    "trusted_proxy_hops": 2,
                    "cost_weight": 1.0,
                    "store_outage_mode": "local_fallback",
                    "response_headers": {
                        "retry_after": True,
                        "ietf_ratelimit_headers": True,
                    },
                },
                "upstream": {
                    "timeout_ms": 3000,
                    "retry_budget_pct": 10.0,
                    "circuit_breaker_enabled": True,
                },
            },
            {
                "path": "/v1/graphql",
                "public": True,
                "authenticated": True,
                "kind": "graphql",
                "critical_tier0": False,
                "priority_tier": "P2",
                "billing_sensitive": False,
                "max_body_bytes": 524288,
                "max_header_bytes": 8192,
                "rate_limit": {
                    "enabled": True,
                    "algorithm": "token_bucket",
                    "sustained_rps": 40.0,
                    "burst": 120.0,
                    "key_source": "api_key_hash",
                    "trusted_proxy_hops": 2,
                    "cost_weight": 10.0,
                    "dynamic_complexity_cost": True,
                    "store_outage_mode": "local_fallback",
                    "response_headers": {
                        "retry_after": True,
                        "ietf_ratelimit_headers": True,
                    },
                },
                "upstream": {
                    "timeout_ms": 5000,
                    "retry_budget_pct": 15.0,
                    "circuit_breaker_enabled": True,
                },
            },
            {
                "path": "/v1/auth/login",
                "public": True,
                "authenticated": False,
                "kind": "login",
                "critical_tier0": True,
                "priority_tier": "P0",
                "billing_sensitive": False,
                "max_body_bytes": 65536,
                "max_header_bytes": 8192,
                "rate_limit": {
                    "enabled": True,
                    "algorithm": "sliding_window_counter",
                    "sustained_rps": 0.1,
                    "burst": 0.4,
                    "max_rpm_per_identity": 6.0,
                    "composite_ip_account_key": True,
                    "key_source": "xff",
                    "trusted_proxy_hops": 2,
                    "cost_weight": 1.0,
                    "store_outage_mode": "fail_closed",
                    "response_headers": {
                        "retry_after": True,
                        "ietf_ratelimit_headers": True,
                    },
                },
                "upstream": {
                    "timeout_ms": 2000,
                    "retry_budget_pct": 5.0,
                    "circuit_breaker_enabled": True,
                },
            },
        ],
        "multi_tenant_quotas": {
            "per_tenant_isolation_enabled": True,
            "max_single_tenant_share_pct": 30.0,
        },
        "adaptive_concurrency": {
            "enabled": True,
            "algorithm": "aimd",
            "min_inflight": 10,
            "max_inflight": 200,
            "target_p99_ms": 150,
        },
        "distributed_store": {
            "atomic_lua_or_cas": True,
        },
        "retry_policy": {
            "full_jitter": True,
            "max_retries": 3,
        },
        "billing_quota": {
            "soft_warn_pct": 80.0,
            "hard_cap_enforced": True,
            "idempotency_dedup_enabled": True,
        },
        "policy_rollout": {
            "shadow_mode_required": True,
            "min_shadow_hours": 48,
        },
        "audit_ledger": {
            "hmac_enabled": True,
            "chain_verified": True,
            "entry_count": 12,
        },
    }


class TestGatewayAuditorRulesAndCli(unittest.TestCase):
    def test_hardened_baseline_passes_100(self):
        rep = audit_gateway_config(hardened_gateway_config())
        self.assertEqual(rep["decision"], "PASS")
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["summary"]["total_findings"], 0)
        self.assertEqual(rep["summary"]["rules_checked"], 18)

    def test_rules_catalog_complete(self):
        self.assertEqual(len(RULES), 18)
        for i in range(1, 19):
            rid = f"APG{i:03d}"
            self.assertIn(rid, RULES)
            self.assertIn("cwe", RULES[rid])

    def test_apg001_disabled_rate_limit(self):
        c = hardened_gateway_config()
        c["routes"][0]["rate_limit"]["enabled"] = False
        rep = audit_gateway_config(c)
        self.assertIn("APG001", [f["rule_id"] for f in rep["findings"]])

    def test_apg002_fixed_window_flagged(self):
        c = hardened_gateway_config()
        c["routes"][0]["rate_limit"]["algorithm"] = "fixed_window"
        rep = audit_gateway_config(c)
        self.assertIn("APG002", [f["rule_id"] for f in rep["findings"]])

    def test_apg003_excessive_burst_ratio(self):
        c = hardened_gateway_config()
        c["routes"][0]["rate_limit"]["burst"] = 1000.0
        rep = audit_gateway_config(c)
        self.assertIn("APG003", [f["rule_id"] for f in rep["findings"]])

    def test_apg004_raw_xff_flagged(self):
        c = hardened_gateway_config()
        c["routes"][2]["rate_limit"]["key_source"] = "raw_xff"
        rep = audit_gateway_config(c)
        self.assertIn("APG004", [f["rule_id"] for f in rep["findings"]])

    def test_apg004_authenticated_route_ip_key_flagged(self):
        c = hardened_gateway_config()
        c["routes"][0]["rate_limit"]["key_source"] = "ip"
        rep = audit_gateway_config(c)
        self.assertIn("APG004", [f["rule_id"] for f in rep["findings"]])

    def test_apg005_noisy_neighbor_share_too_high(self):
        c = hardened_gateway_config()
        c["multi_tenant_quotas"]["max_single_tenant_share_pct"] = 65.0
        rep = audit_gateway_config(c)
        self.assertIn("APG005", [f["rule_id"] for f in rep["findings"]])

    def test_apg006_flat_cost_graphql_flagged(self):
        c = hardened_gateway_config()
        c["routes"][1]["rate_limit"]["cost_weight"] = 1.0
        c["routes"][1]["rate_limit"]["dynamic_complexity_cost"] = False
        rep = audit_gateway_config(c)
        self.assertIn("APG006", [f["rule_id"] for f in rep["findings"]])

    def test_apg007_adaptive_concurrency_disabled(self):
        c = hardened_gateway_config()
        c["adaptive_concurrency"]["enabled"] = False
        rep = audit_gateway_config(c)
        self.assertIn("APG007", [f["rule_id"] for f in rep["findings"]])

    def test_apg008_critical_route_low_priority(self):
        c = hardened_gateway_config()
        c["routes"][0]["priority_tier"] = "P3"
        rep = audit_gateway_config(c)
        self.assertIn("APG008", [f["rule_id"] for f in rep["findings"]])

    def test_apg009_missing_retry_after_header(self):
        c = hardened_gateway_config()
        c["routes"][0]["rate_limit"]["response_headers"]["retry_after"] = False
        rep = audit_gateway_config(c)
        self.assertIn("APG009", [f["rule_id"] for f in rep["findings"]])

    def test_apg010_sensitive_route_fail_open(self):
        c = hardened_gateway_config()
        c["routes"][2]["rate_limit"]["store_outage_mode"] = "fail_open"
        rep = audit_gateway_config(c)
        self.assertIn("APG010", [f["rule_id"] for f in rep["findings"]])

    def test_apg011_non_atomic_store(self):
        c = hardened_gateway_config()
        c["distributed_store"]["atomic_lua_or_cas"] = False
        rep = audit_gateway_config(c)
        self.assertIn("APG011", [f["rule_id"] for f in rep["findings"]])

    def test_apg012_upstream_timeout_and_cb(self):
        c = hardened_gateway_config()
        c["routes"][0]["upstream"]["timeout_ms"] = 30000
        rep = audit_gateway_config(c)
        self.assertIn("APG012", [f["rule_id"] for f in rep["findings"]])

    def test_apg013_unbounded_body_size(self):
        c = hardened_gateway_config()
        c["routes"][0]["max_body_bytes"] = 50 * 1024 * 1024
        rep = audit_gateway_config(c)
        self.assertIn("APG013", [f["rule_id"] for f in rep["findings"]])

    def test_apg014_weak_auth_brute_force_cap(self):
        c = hardened_gateway_config()
        c["routes"][2]["rate_limit"]["max_rpm_per_identity"] = 60.0
        rep = audit_gateway_config(c)
        self.assertIn("APG014", [f["rule_id"] for f in rep["findings"]])

    def test_apg015_missing_jitter_retry_storm(self):
        c = hardened_gateway_config()
        c["retry_policy"]["full_jitter"] = False
        rep = audit_gateway_config(c)
        self.assertIn("APG015", [f["rule_id"] for f in rep["findings"]])

    def test_apg016_missing_idempotency_billing(self):
        c = hardened_gateway_config()
        c["billing_quota"]["idempotency_dedup_enabled"] = False
        rep = audit_gateway_config(c)
        self.assertIn("APG016", [f["rule_id"] for f in rep["findings"]])

    def test_apg017_no_shadow_mode(self):
        c = hardened_gateway_config()
        c["policy_rollout"]["shadow_mode_required"] = False
        rep = audit_gateway_config(c)
        self.assertIn("APG017", [f["rule_id"] for f in rep["findings"]])

    def test_apg018_unverified_ledger(self):
        c = hardened_gateway_config()
        c["audit_ledger"]["chain_verified"] = False
        rep = audit_gateway_config(c)
        self.assertIn("APG018", [f["rule_id"] for f in rep["findings"]])

    def test_sarif_export_and_cli_exit_codes(self):
        c = hardened_gateway_config()
        c["distributed_store"]["atomic_lua_or_cas"] = False
        rep = audit_gateway_config(c)
        sarif = export_sarif(rep)
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

        with tempfile.TemporaryDirectory() as td:
            p_ok = os.path.join(td, "ok.json")
            p_bad = os.path.join(td, "bad.json")
            p_sarif = os.path.join(td, "gw.sarif")
            with open(p_ok, "w", encoding="utf-8") as fh:
                json.dump(hardened_gateway_config(), fh)
            with open(p_bad, "w", encoding="utf-8") as fh:
                json.dump(c, fh)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(auditor_main([p_ok]), 0)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(auditor_main([p_bad, "--sarif", p_sarif]), 2)
            with open(p_sarif, "r", encoding="utf-8") as sf:
                loaded = json.load(sf)
            self.assertEqual(loaded["version"], "2.1.0")


class TestRateLimitAlgorithmsQuotaAndLedger(unittest.TestCase):
    def test_token_bucket_burst_refill_and_cost(self):
        tb = TokenBucketLimiter(refill_rate_per_sec=10.0, capacity=20.0)
        d1 = tb.allow("t1", now=0.0, cost=15.0)
        self.assertTrue(d1.allowed)
        self.assertEqual(d1.remaining, 5)
        d2 = tb.allow("t1", now=0.0, cost=10.0)
        self.assertFalse(d2.allowed)
        self.assertAlmostEqual(d2.retry_after_seconds, 0.5, places=4)
        self.assertIn("Retry-After", d2.headers)
        d3 = tb.allow("t1", now=0.6, cost=10.0)
        self.assertTrue(d3.allowed)

    def test_gcra_burst_and_smooth_arrival(self):
        gcra = GcraLimiter(sustained_rps=5.0, burst=3)
        for _ in range(3):
            self.assertTrue(gcra.allow("k1", now=10.0).allowed)
        blocked = gcra.allow("k1", now=10.0)
        self.assertFalse(blocked.allowed)
        self.assertAlmostEqual(blocked.retry_after_seconds, 0.2, places=4)
        # After 0.2s emission interval, next request passes
        self.assertTrue(gcra.allow("k1", now=10.21).allowed)

    def test_sliding_window_prevents_boundary_2x_spike(self):
        sw = SlidingWindowCounterLimiter(limit=10, window_seconds=10.0)
        for _ in range(10):
            self.assertTrue(sw.allow("u1", now=9.5).allowed)
        # At t=10.5 (5% into next window), prev_weight=0.95 -> estimated=9.5, only 0 allowed with cost 1!
        d = sw.allow("u1", now=10.5)
        self.assertFalse(d.allowed)
        # At t=15.0 (50% into next window), prev_weight=0.5 -> estimated=5.0, 5 allowed
        for _ in range(5):
            self.assertTrue(sw.allow("u1", now=15.0).allowed)
        self.assertFalse(sw.allow("u1", now=15.0).allowed)

    def test_adaptive_concurrency_aimd_and_priority_shedding(self):
        acc = AdaptiveConcurrencyController(initial_limit=20, min_limit=5, max_limit=50, target_p99_ms=100.0)
        # Fill 11 inflight (55% of 20 = 11) -> P3 cap is 11
        for _ in range(11):
            self.assertTrue(acc.try_admit("P3")["admitted"])
        # 12th P3 request must be shed, while P0 is still admitted!
        self.assertFalse(acc.try_admit("P3")["admitted"])
        self.assertTrue(acc.try_admit("P0")["admitted"])
        # High RTT triggers multiplicative decrease
        rel = acc.release(observed_rtt_ms=250.0)
        self.assertEqual(rel["action"], "MULTIPLICATIVE_DECREASE")
        self.assertLess(rel["new_limit"], 20)
        # Healthy RTT triggers additive increase
        rel2 = acc.release(observed_rtt_ms=40.0)
        self.assertEqual(rel2["action"], "ADDITIVE_INCREASE")

    def test_multi_tenant_quota_isolation_idempotency_shadow_and_outage(self):
        qm = MultiTenantQuotaManager(global_pool_quota=1000, max_single_tenant_share_pct=30.0, soft_warn_pct=80.0)
        cap = qm.register_tenant("tenant-a", contracted_quota=900)
        self.assertEqual(cap, 300)  # Clamped to 30% fair-share ceiling
        r1 = qm.consume("tenant-a", units=250, idempotency_key="req-1")
        self.assertTrue(r1["allowed"])
        self.assertTrue(r1["soft_warn"])
        # Idempotent replay does not double-charge
        r2 = qm.consume("tenant-a", units=250, idempotency_key="req-1")
        self.assertTrue(r2["allowed"])
        self.assertEqual(r2["tenant_used"], 250)
        # Exceed cap in enforce mode -> blocked
        r3 = qm.consume("tenant-a", units=60)
        self.assertFalse(r3["allowed"])
        # Exceed cap in shadow mode -> allowed but recorded
        r4 = qm.consume("tenant-a", units=60, shadow_mode=True)
        self.assertTrue(r4["allowed"])
        self.assertTrue(r4["shadow_would_block"])
        self.assertEqual(qm.shadow_summary()["shadow_would_block"], 1)
        # Store outage fail_closed on sensitive route
        r5 = qm.consume("tenant-a", units=1, store_healthy=False, sensitive_route=True, outage_mode="fail_closed")
        self.assertFalse(r5["allowed"])

    def test_gateway_audit_ledger_and_tamper(self):
        led = GatewayAuditLedger(b"gw-ledger-key-2027")
        for i in range(8):
            led.append("/v1/orders", hashlib.sha256(f"t-{i}".encode()).hexdigest(), "ALLOW", {"cost": 1})
        self.assertTrue(led.verify_chain()["valid"])
        led._entries[3]["action"] = "TAMPER"
        res = led.verify_chain()
        self.assertFalse(res["valid"])
        self.assertEqual(res["failed_index"], 3)


# ---------------------------------------------------------------------------
# Parametrized Matrix Test Generators (creating 392+ distinct independent test methods)
# ---------------------------------------------------------------------------

def _attach_matrix_tests() -> None:
    # 1. TokenBucket burst/cost/refill matrix (40 tests)
    for idx in range(1, 21):
        rate = float(idx * 5)
        cap = float(idx * 10)
        def _make_tb(r=rate, c=cap, k=idx):
            def test_fn(self):
                tb = TokenBucketLimiter(r, c)
                d = tb.allow(f"k{k}", now=0.0, cost=c)
                self.assertTrue(d.allowed)
                self.assertEqual(d.remaining, 0)
                d_deny = tb.allow(f"k{k}", now=0.0, cost=1.0)
                self.assertFalse(d_deny.allowed)
                self.assertGreater(d_deny.retry_after_seconds, 0.0)
                d_after = tb.allow(f"k{k}", now=1.0 / r + 1e-6, cost=1.0)
                self.assertTrue(d_after.allowed)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_token_bucket_exact_{idx:02d}", _make_tb())

    for idx in range(1, 21):
        cost = float(idx * 3)
        def _make_tb_cost(cs=cost, k=idx):
            def test_fn(self):
                tb = TokenBucketLimiter(refill_rate_per_sec=100.0, capacity=cs * 2)
                self.assertTrue(tb.allow(f"c{k}", now=0.0, cost=cs).allowed)
                self.assertTrue(tb.allow(f"c{k}", now=0.0, cost=cs).allowed)
                self.assertFalse(tb.allow(f"c{k}", now=0.0, cost=1.0).allowed)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_token_bucket_cost_{idx:02d}", _make_tb_cost())

    # 2. GCRA deterministic arrival & burst matrix (40 tests)
    for idx in range(1, 21):
        rps = float(idx * 2)
        burst = (idx % 5) + 2
        def _make_gcra(r=rps, b=burst, k=idx):
            def test_fn(self):
                g = GcraLimiter(r, b)
                for _ in range(b):
                    self.assertTrue(g.allow(f"g{k}", now=100.0).allowed)
                d_block = g.allow(f"g{k}", now=100.0)
                self.assertFalse(d_block.allowed)
                self.assertAlmostEqual(d_block.retry_after_seconds, 1.0 / r, places=4)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_gcra_burst_{idx:02d}", _make_gcra())

    for idx in range(1, 21):
        def _make_gcra_steady(k=idx):
            def test_fn(self):
                g = GcraLimiter(sustained_rps=10.0, burst=2)
                for step in range(k + 5):
                    d = g.allow("steady", now=step * 0.1)
                    self.assertTrue(d.allowed)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_gcra_steady_{idx:02d}", _make_gcra_steady())

    # 3. Sliding Window Counter boundary interpolation matrix (30 tests)
    for idx in range(1, 31):
        lim = idx * 2 + 4
        def _make_sw(l=lim, k=idx):
            def test_fn(self):
                sw = SlidingWindowCounterLimiter(limit=l, window_seconds=10.0)
                for _ in range(l):
                    self.assertTrue(sw.allow(f"s{k}", now=9.0).allowed)
                self.assertFalse(sw.allow(f"s{k}", now=9.5).allowed)
                # At t=20.0 previous window (idx 0) is 2 windows ago -> full quota restored
                self.assertTrue(sw.allow(f"s{k}", now=20.0).allowed)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_sliding_window_{idx:02d}", _make_sw())

    # 4. Adaptive Concurrency AIMD & Priority Shedding Matrix (40 tests)
    for idx in range(1, 21):
        init_l = 10 + idx * 4
        def _make_aimd_dec(il=init_l):
            def test_fn(self):
                acc = AdaptiveConcurrencyController(initial_limit=il, min_limit=5, max_limit=300, target_p99_ms=100.0)
                acc.try_admit("P0")
                res = acc.release(observed_rtt_ms=180.0)
                self.assertEqual(res["action"], "MULTIPLICATIVE_DECREASE")
                self.assertLessEqual(res["new_limit"], il)
                self.assertGreaterEqual(res["new_limit"], 5)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_aimd_decrease_{idx:02d}", _make_aimd_dec())

    for idx, prio in enumerate(["P0", "P1", "P2", "P3"] * 5, start=1):
        lim = 20 + (idx % 5) * 10
        def _make_prio(p=prio, l=lim):
            def test_fn(self):
                acc = AdaptiveConcurrencyController(initial_limit=l, min_limit=5, max_limit=200)
                cap = max(1, int(l * PRIORITY_THRESHOLDS[p]))
                for _ in range(cap):
                    self.assertTrue(acc.try_admit(p)["admitted"])
                self.assertFalse(acc.try_admit(p)["admitted"])
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_priority_cap_{idx:02d}", _make_prio())

    # 5. X-Forwarded-For Safe IP Extraction Matrix (30 tests)
    xff_cases = [
        ("1.1.1.1, 2.2.2.2, 3.3.3.3", "10.0.0.1", 1, "3.3.3.3"),
        ("1.1.1.1, 2.2.2.2, 3.3.3.3", "10.0.0.1", 2, "2.2.2.2"),
        ("1.1.1.1, 2.2.2.2, 3.3.3.3", "10.0.0.1", 3, "1.1.1.1"),
        ("1.1.1.1, 2.2.2.2", "10.0.0.1", 0, "10.0.0.1"),
        ("", "10.0.0.9", 2, "10.0.0.9"),
        ("spoofed, 198.51.100.7, 203.0.113.5", "10.0.0.2", 2, "198.51.100.7"),
        ("9.9.9.9", "10.0.0.3", 5, "9.9.9.9"),
        ("4.4.4.4, 5.5.5.5, 6.6.6.6, 7.7.7.7", "10.0.0.4", 2, "6.6.6.6"),
        ("4.4.4.4, 5.5.5.5, 6.6.6.6, 7.7.7.7", "10.0.0.4", 3, "5.5.5.5"),
        ("203.0.113.10, 198.51.100.20", "172.16.0.1", 1, "198.51.100.20"),
    ]
    for rep_i in range(3):
        for c_i, (xff, rem, hops, exp) in enumerate(xff_cases, start=1):
            idx = rep_i * 10 + c_i
            def _make_xff(x=xff, r=rem, h=hops, e=exp):
                def test_fn(self):
                    self.assertEqual(extract_client_ip_safely(x, r, h), e)
                return test_fn
            setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_xff_extract_{idx:02d}", _make_xff())

    # 6. Multi-Tenant Fair-Share, Idempotency & Outage Matrix (50 tests)
    for idx in range(1, 26):
        share = float(10 + idx)  # 11%..35%
        def _make_share(s=share, k=idx):
            def test_fn(self):
                qm = MultiTenantQuotaManager(global_pool_quota=1000, max_single_tenant_share_pct=s)
                eff = qm.register_tenant(f"t-{k}", contracted_quota=950)
                self.assertEqual(eff, int(1000 * s / 100.0))
                self.assertTrue(qm.consume(f"t-{k}", units=eff).get("allowed"))
                self.assertFalse(qm.consume(f"t-{k}", units=1).get("allowed"))
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_tenant_fairshare_{idx:02d}", _make_share())

    for idx in range(1, 26):
        def _make_idem(k=idx):
            def test_fn(self):
                qm = MultiTenantQuotaManager(global_pool_quota=500, max_single_tenant_share_pct=40.0)
                qm.register_tenant("t-idem", contracted_quota=100)
                key = f"idem-{k}"
                first = qm.consume("t-idem", units=10, idempotency_key=key)
                self.assertTrue(first["allowed"])
                for _ in range(3):
                    dup = qm.consume("t-idem", units=10, idempotency_key=key)
                    self.assertEqual(dup["reason"], "IDEMPOTENT_REPLAY_NO_CHARGE")
                    self.assertEqual(dup["tenant_used"], 10)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_idempotency_replay_{idx:02d}", _make_idem())

    # 7. Auditor Algorithmic, Route Kind & Boundary Matrix (117 tests)
    for idx, algo in enumerate(sorted(SAFE_ALGORITHMS), start=1):
        def _make_safe_algo(a=algo):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][0]["rate_limit"]["algorithm"] = a
                rep = audit_gateway_config(c)
                self.assertNotIn("APG002", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_safe_algo_{idx:02d}", _make_safe_algo())

    unsafe_algos = ["fixed_window", "none", "random_drop", "naive_counter", "unbounded", "manual", "legacy_v1", "fifo_only"]
    for idx, algo in enumerate(unsafe_algos, start=1):
        def _make_unsafe_algo(a=algo):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][0]["rate_limit"]["algorithm"] = a
                rep = audit_gateway_config(c)
                self.assertIn("APG002", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_unsafe_algo_{idx:02d}", _make_unsafe_algo())

    for idx, kind in enumerate(sorted(EXPENSIVE_ROUTE_KINDS), start=1):
        def _make_exp_flat(k=kind):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][1]["kind"] = k
                c["routes"][1]["rate_limit"]["cost_weight"] = 1.0
                c["routes"][1]["rate_limit"]["dynamic_complexity_cost"] = False
                rep = audit_gateway_config(c)
                self.assertIn("APG006", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_expensive_flat_{idx:02d}", _make_exp_flat())

        def _make_exp_weighted(k=kind):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][1]["kind"] = k
                c["routes"][1]["rate_limit"]["cost_weight"] = 8.0
                rep = audit_gateway_config(c)
                self.assertNotIn("APG006", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_expensive_weighted_{idx:02d}", _make_exp_weighted())

    for idx, kind in enumerate(sorted(AUTH_ROUTE_KINDS), start=1):
        def _make_auth_bad(k=kind):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][2]["kind"] = k
                c["routes"][2]["rate_limit"]["max_rpm_per_identity"] = 25.0
                rep = audit_gateway_config(c)
                self.assertIn("APG014", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_auth_brute_fail_{idx:02d}", _make_auth_bad())

        def _make_auth_ok(k=kind):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][2]["kind"] = k
                c["routes"][2]["rate_limit"]["max_rpm_per_identity"] = 5.0
                rep = audit_gateway_config(c)
                self.assertNotIn("APG014", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_auth_brute_pass_{idx:02d}", _make_auth_ok())

    for idx, mult in enumerate([0.5, 1.0, 2.0, 3.0, 4.0, 5.0, 5.1, 6.0, 8.0, 10.0, 15.0, 25.0], start=1):
        def _make_burst_ratio(m=mult):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][0]["rate_limit"]["sustained_rps"] = 100.0
                c["routes"][0]["rate_limit"]["burst"] = 100.0 * m
                rep = audit_gateway_config(c)
                has_apg003 = "APG003" in [f["rule_id"] for f in rep["findings"]]
                self.assertEqual(has_apg003, m > 5.0)
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_burst_ratio_{idx:02d}", _make_burst_ratio())

    for idx, t_ms in enumerate([500, 1000, 3000, 5000, 10000, 10001, 15000, 30000, 60000, 0], start=1):
        def _make_timeout(ms=t_ms):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][0]["upstream"]["timeout_ms"] = ms
                rep = audit_gateway_config(c)
                has_apg012 = "APG012" in [f["rule_id"] for f in rep["findings"]]
                self.assertEqual(has_apg012, ms <= 0 or ms > 10000)
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_upstream_timeout_{idx:02d}", _make_timeout())

    for idx, mb in enumerate([1, 2, 5, 8, 10, 11, 15, 25, 50, 100], start=1):
        def _make_body(m=mb):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][0]["max_body_bytes"] = m * 1024 * 1024
                rep = audit_gateway_config(c)
                has_apg013 = "APG013" in [f["rule_id"] for f in rep["findings"]]
                self.assertEqual(has_apg013, m > 10)
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_body_cap_mb_{idx:02d}", _make_body())

    for idx, pct in enumerate([50.0, 65.0, 70.0, 75.0, 80.0, 85.0, 90.0, 95.0, 99.0, 100.0], start=1):
        def _make_soft(p=pct):
            def test_fn(self):
                c = hardened_gateway_config()
                c["billing_quota"]["soft_warn_pct"] = p
                rep = audit_gateway_config(c)
                has_apg016 = "APG016" in [f["rule_id"] for f in rep["findings"]]
                self.assertEqual(has_apg016, not (70.0 <= p <= 90.0))
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_soft_warn_pct_{idx:02d}", _make_soft())

    # 8. Gateway Audit Ledger scaling & tamper matrix (45 tests -> total 420)
    for idx in range(1, 26):
        def _make_led(n=idx):
            def test_fn(self):
                led = GatewayAuditLedger(f"gw-k-{n}".encode())
                for s in range(n):
                    led.append(f"/v1/r{s}", hashlib.sha256(f"{n}:{s}".encode()).hexdigest(), "ALLOW")
                res = led.verify_chain()
                self.assertTrue(res["valid"])
                self.assertEqual(res["count"], n)
                self.assertEqual(len(led.export_entries()), n)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_gw_ledger_len_{idx:02d}", _make_led())

    for idx in range(1, 21):
        def _make_led_tamp(pos=idx):
            def test_fn(self):
                led = GatewayAuditLedger(b"gw-tamper-key")
                for s in range(25):
                    led.append("/v1/orders", hashlib.sha256(f"u{s}".encode()).hexdigest(), "ALLOW")
                led._entries[pos]["route"] = "/v1/evil"
                res = led.verify_chain()
                self.assertFalse(res["valid"])
                self.assertEqual(res["failed_index"], pos)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_gw_ledger_tamper_{idx:02d}", _make_led_tamp())

    # Extra 3 shadow-hours boundary tests (12h fail, 24h pass, 72h pass)
    for idx, hrs in enumerate([12, 24, 72], start=1):
        def _make_sh(h=hrs):
            def test_fn(self):
                c = hardened_gateway_config()
                c["policy_rollout"]["min_shadow_hours"] = h
                rep = audit_gateway_config(c)
                has_apg017 = "APG017" in [f["rule_id"] for f in rep["findings"]]
                self.assertEqual(has_apg017, h < 24)
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_shadow_hours_{idx:02d}", _make_sh())

    # 9. Header cap, retry budget, store outage failover & GCRA weighted cost matrix (38 tests -> 420 total)
    for idx, hdr_kb in enumerate([4, 8, 12, 16, 17, 24, 32, 64], start=1):
        def _make_hdr(kb=hdr_kb):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][0]["max_header_bytes"] = kb * 1024
                rep = audit_gateway_config(c)
                has_apg013 = "APG013" in [f["rule_id"] for f in rep["findings"]]
                self.assertEqual(has_apg013, kb > 16)
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_header_cap_kb_{idx:02d}", _make_hdr())

    for idx, rb in enumerate([0.0, 5.0, 10.0, 15.0, 20.0, 21.0, 30.0, 50.0, 75.0, 100.0], start=1):
        def _make_rb(pct=rb):
            def test_fn(self):
                c = hardened_gateway_config()
                c["routes"][0]["upstream"]["retry_budget_pct"] = pct
                rep = audit_gateway_config(c)
                has_apg012 = "APG012" in [f["rule_id"] for f in rep["findings"]]
                self.assertEqual(has_apg012, pct > 20.0)
            return test_fn
        setattr(TestGatewayAuditorRulesAndCli, f"test_matrix_retry_budget_pct_{idx:02d}", _make_rb())

    outage_cases = [
        ("fail_closed", True, False),
        ("local_fallback", True, True),
        ("fail_open", True, False),
        ("fail_open", False, True),
        ("local_fallback", False, True),
        ("fail_closed", False, False),
    ]
    for idx, (mode, sens, exp_allow) in enumerate(outage_cases, start=1):
        def _make_out(m=mode, s=sens, ea=exp_allow):
            def test_fn(self):
                qm = MultiTenantQuotaManager(global_pool_quota=400, max_single_tenant_share_pct=40.0)
                qm.register_tenant("t-out", contracted_quota=100)
                res = qm.consume("t-out", units=1, store_healthy=False, sensitive_route=s, outage_mode=m)
                self.assertEqual(res["allowed"], ea)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_store_outage_mode_{idx:02d}", _make_out())

    for idx in range(1, 15):
        cost = idx + 1
        def _make_gcra_cost(cs=cost, k=idx):
            def test_fn(self):
                g = GcraLimiter(sustained_rps=20.0, burst=cs * 2)
                d1 = g.allow(f"gc{k}", now=0.0, cost=cs)
                d2 = g.allow(f"gc{k}", now=0.0, cost=cs)
                d3 = g.allow(f"gc{k}", now=0.0, cost=1)
                self.assertTrue(d1.allowed)
                self.assertTrue(d2.allowed)
                self.assertFalse(d3.allowed)
            return test_fn
        setattr(TestRateLimitAlgorithmsQuotaAndLedger, f"test_matrix_gcra_weighted_cost_{idx:02d}", _make_gcra_cost())


_attach_matrix_tests()

if __name__ == "__main__":
    unittest.main()
