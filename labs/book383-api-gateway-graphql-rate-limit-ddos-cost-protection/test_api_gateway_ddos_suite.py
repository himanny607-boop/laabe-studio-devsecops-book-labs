#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 383 Companion Lab (Lab #144) — 625 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from api_gateway_attestation_ledger_and_gate import (
    ApiGatewayAttestationLedger,
    ApiGatewayDriftMonitor,
    ApiGatewayReleaseGate,
    ApiGatewaySecurityError,
    contains_sensitive_gateway_secret,
)
from api_gateway_ddos_policy_auditor import (
    RULE_CATALOG,
    audit_api_gateway_policy,
    build_hardened_api_gateway_policy,
)
from graphql_complexity_and_dow_engine import (
    DdosWalletCostProtectionEngine,
    GraphQlOperation,
    GraphQlQueryCostAnalyzer,
    TokenBucketRateLimitSimulator,
    UnsafeApiGatewayError,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "APIGW001": lambda p: p["graphql_protection"].__setitem__("max_query_depth", 25),
    "APIGW002": lambda p: p["graphql_protection"].__setitem__("max_query_complexity", 5000),
    "APIGW003": lambda p: p["graphql_protection"].__setitem__("max_batch_aliases", 50),
    "APIGW004": lambda p: p["graphql_protection"].__setitem__("introspection_disabled_in_prod", False),
    "APIGW005": lambda p: p["graphql_protection"].__setitem__("persisted_queries_required", False),
    "APIGW006": lambda p: p["graphql_protection"].__setitem__("field_level_authz_enforced", False),
    "APIGW007": lambda p: p["rate_limiting"].__setitem__("token_bucket_enabled", False),
    "APIGW008": lambda p: p["rate_limiting"].__setitem__("per_tenant_rps_limit", 10000),
    "APIGW009": lambda p: p["rate_limiting"].__setitem__("burst_capacity_multiplier", 10.0),
    "APIGW010": lambda p: p["rate_limiting"].__setitem__("http_429_retry_after_enabled", False),
    "APIGW011": lambda p: p["rate_limiting"].__setitem__("max_request_body_kb", 32768),
    "APIGW012": lambda p: p["ddos_and_dow_finops"].__setitem__("waf_bot_challenge_enabled", False),
    "APIGW013": lambda p: p["ddos_and_dow_finops"].__setitem__("daily_egress_spend_cap_usd", 25000.0),
    "APIGW014": lambda p: p["ddos_and_dow_finops"].__setitem__("origin_shield_cache_enabled", False),
    "APIGW015": lambda p: p["ddos_and_dow_finops"].__setitem__("upstream_timeout_ms", 60000),
    "APIGW016": lambda p: p["ddos_and_dow_finops"].__setitem__("circuit_breaker_error_pct", 95.0),
    "APIGW017": lambda p: p["edge_security"].__setitem__("mtls_or_jwt_edge_auth", False),
    "APIGW018": lambda p: p["edge_security"].__setitem__("rate_limit_telemetry_alert_pct", 99.0),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "gateway_5xx_pct": lambda t: t.__setitem__("gateway_5xx_pct", 9.5),
    "p99_gateway_latency_ms": lambda t: t.__setitem__("p99_gateway_latency_ms", 1800.0),
    "graphql_depth_violations_per_min": lambda t: t.__setitem__("graphql_depth_violations_per_min", 40),
    "daily_egress_spend_usd": lambda t: t.__setitem__("daily_egress_spend_usd", 1950.0),
    "origin_cpu_saturation_pct": lambda t: t.__setitem__("origin_cpu_saturation_pct", 98.0),
    "unauthenticated_bypass_events": lambda t: t.__setitem__("unauthenticated_bypass_events", 2),
    "waf_bypass_rate_pct": lambda t: t.__setitem__("waf_bypass_rate_pct", 18.0),
}


class TestApiGatewayPolicyAuditor(unittest.TestCase):
    def test_hardened_policy_passes_100_and_sarif_valid(self) -> None:
        res = audit_api_gateway_policy(build_hardened_api_gateway_policy())
        self.assertTrue(res["passed"])
        self.assertFalse(res["blocking_failed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["total_rules"], 18)
        self.assertEqual(res["sarif"]["version"], "2.1.0")
        self.assertEqual(res["sarif"]["runs"][0]["results"], [])

    def test_empty_or_malformed_policy_fails(self) -> None:
        res = audit_api_gateway_policy({})
        self.assertFalse(res["passed"])
        self.assertTrue(res["blocking_failed"])
        self.assertEqual(res["failed_rules"], 18)


for _rid, _lvl, _, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, lvl: str = _lvl):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_api_gateway_policy()
            RULE_MUTATIONS[rid](p)
            res = audit_api_gateway_policy(p)
            self.assertFalse(res["passed"])
            self.assertEqual(res["blocking_failed"], lvl == "error")
            self.assertEqual([f["rule_id"] for f in res["findings"]], [rid])
        return _t
    setattr(TestApiGatewayPolicyAuditor, f"test_single_rule_failure_{_rid}", _mk_single())

for _a, _b in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(a: str = _a, b: str = _b):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_api_gateway_policy()
            RULE_MUTATIONS[a](p)
            RULE_MUTATIONS[b](p)
            res = audit_api_gateway_policy(p)
            self.assertEqual(res["failed_rules"], 2)
            ids = {f["rule_id"] for f in res["findings"]}
            self.assertEqual(ids, {a, b})
        return _t
    setattr(TestApiGatewayPolicyAuditor, f"test_pair_rule_failure_{_a}_{_b}", _mk_pair())


class TestGraphQlAndDowEngine(unittest.TestCase):
    def test_safe_graphql_operations_pass(self) -> None:
        analyzer = GraphQlQueryCostAnalyzer()
        ops = [
            GraphQlOperation("GetOrderSummary", 4, 28, 2, False),
            GraphQlOperation("GetBillingLedger", 5, 40, 1, False),
        ]
        rep = analyzer.evaluate_operations(ops, strict=True)
        self.assertTrue(rep["safe"])
        self.assertEqual(rep["blocked_count"], 0)
        self.assertEqual(rep["total_effective_cost"], 96)

    def test_introspection_and_alias_bomb_blocked(self) -> None:
        analyzer = GraphQlQueryCostAnalyzer(max_depth=7, max_complexity=250, max_aliases=8)
        bad = [
            GraphQlOperation("Introspect", 2, 10, 1, True),
            GraphQlOperation("AliasBomb", 5, 45, 12, False),
        ]
        rep = analyzer.evaluate_operations(bad, strict=False)
        self.assertFalse(rep["safe"])
        self.assertEqual(rep["blocked_count"], 2)
        with self.assertRaises(UnsafeApiGatewayError):
            analyzer.evaluate_operations(bad, strict=True)

    def test_token_bucket_rate_limit_sheds_flood(self) -> None:
        sim = TokenBucketRateLimitSimulator()
        nom = sim.simulate_burst(200.0, 400.0, 150, 1.0)
        self.assertEqual(nom["throttled_429"], 0)
        flood = sim.simulate_burst(100.0, 200.0, 1000, 1.0)
        self.assertGreater(flood["throttled_429"], 700)
        self.assertGreaterEqual(flood["retry_after_seconds"], 1)

    def test_dow_cost_protection_blocks_unbounded_flood(self) -> None:
        eng = DdosWalletCostProtectionEngine()
        ok = eng.evaluate_flood(5000, 300, 0.85, 0.90, daily_budget_cap_usd=500.0)
        self.assertTrue(ok["within_daily_cap"])
        self.assertEqual(ok["cost_protection_score_pct"], 100.0)
        bad = eng.evaluate_flood(80000, 3600, 0.10, 0.10, daily_budget_cap_usd=500.0)
        self.assertFalse(bad["within_daily_cap"])
        self.assertLess(bad["cost_protection_score_pct"], 60.0)


for _depth in (1, 4, 8):
    for _aliases in (1, 3, 6):
        def _mk_gql(d: int = _depth, a: int = _aliases):
            def _t(self: unittest.TestCase) -> None:
                rep = GraphQlQueryCostAnalyzer().evaluate_operations([GraphQlOperation("Op", d, 20, a, False)], strict=True)
                self.assertTrue(rep["safe"])
            return _t
        setattr(TestGraphQlAndDowEngine, f"test_graphql_grid_d{d if False else _depth}_a{_aliases}", _mk_gql())


class TestApiGatewayAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "gateway_5xx_pct": 0.12,
            "p99_gateway_latency_ms": 48.0,
            "graphql_depth_violations_per_min": 0,
            "daily_egress_spend_usd": 42.5,
            "origin_cpu_saturation_pct": 34.0,
            "unauthenticated_bypass_events": 0,
            "waf_bypass_rate_pct": 0.4,
        }

    def test_ledger_chain_verifies_and_detects_tamper(self) -> None:
        ledger = ApiGatewayAttestationLedger("super-secret-apigw-key-2027")
        ledger.append("edge-ci", "update_waf_rules", {"rules_hash": "sha256:abc123", "max_depth": 7})
        ledger.append("finops-bot", "verify_dow_cap", {"daily_cap_usd": 500})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["details"]["max_depth"] = 99
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_raw_gateway_secrets(self) -> None:
        ledger = ApiGatewayAttestationLedger("super-secret-apigw-key-2027")
        with self.assertRaises(ApiGatewaySecurityError):
            ledger.append("ops", "bad_cfg", {"token": "gw_admin_secret9988776655"})
        self.assertTrue(contains_sensitive_gateway_secret("cf_edge_tok_1234567890abcd"))

    def test_healthy_gate_approves(self) -> None:
        res = ApiGatewayReleaseGate().evaluate(build_hardened_api_gateway_policy(), self.healthy_tel, 100.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = ApiGatewayDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestApiGatewayAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [0.85, 0.92], DRIFT_PAIRS), 419))
# 2 + 18 + 153 + 4 + 9 + 3 + 7 + 419 + 10 = 625 tests
for _idx, (_rid, _hit, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, hit: float = _hit, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_api_gateway_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            dow = DdosWalletCostProtectionEngine().evaluate_flood(2000, 120, hit, 0.90)
            gate = ApiGatewayReleaseGate().evaluate(p, tel, dow["cost_protection_score_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestApiGatewayAttestationDriftAndGate, f"test_integrated_apigw_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES[:10], start=1):
    def _mk_low_score(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_api_gateway_policy()
            RULE_MUTATIONS[rid](p)
            gate = ApiGatewayReleaseGate().evaluate(p, self.healthy_tel, 60.0)
            self.assertFalse(gate["approved"])
            self.assertIn("cost_protection_below_95", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestApiGatewayAttestationDriftAndGate, f"test_low_cost_protection_blocks_{_idx:02d}", _mk_low_score())


if __name__ == "__main__":
    unittest.main()
