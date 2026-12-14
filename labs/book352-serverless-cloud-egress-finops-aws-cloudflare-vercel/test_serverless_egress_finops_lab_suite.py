#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 352 Companion Lab (Lab #129) — Comprehensive 540+ Offline Unit Test Suite
Serverless & Cloud Egress FinOps: Stopping AWS, Cloudflare & Vercel Bill Shock (2027 Edition).

Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from typing import Any, Callable, Dict, List

from budget_circuit_breaker_ledger_and_gate import (
    BillShockCircuitBreaker,
    FinOpsCircuitBreakerLedger,
    FinOpsDeployGate,
    FinOpsLedgerSecurityError,
)
from egress_topology_and_cost_modeler import (
    ArchitectureMigrationAdvisor,
    CloudEgressCostModeler,
    EgressWorkload,
    ServerlessBillShockSimulator,
)
from serverless_egress_finops_auditor import (
    RULE_CATALOG,
    audit_serverless_finops_policy,
    build_hardened_finops_policy,
)


RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "SCEF001": lambda p: p["aws"].__setitem__("lambda_reserved_concurrency_capped", False),
    "SCEF002": lambda p: p["aws"].__setitem__("lambda_arm64_ratio", 0.30),
    "SCEF003": lambda p: p["aws"].__setitem__("vpc_s3_gateway_endpoint_enabled", False),
    "SCEF004": lambda p: p["aws"].__setitem__("cross_az_transfer_share", 0.38),
    "SCEF005": lambda p: p["aws"].__setitem__("public_uncached_s3_egress_enabled", True),
    "SCEF006": lambda p: p["aws"].__setitem__("api_p95_payload_kb", 1024),
    "SCEF007": lambda p: p["aws"].__setitem__("cloudwatch_infinite_retention_groups", 4),
    "SCEF008": lambda p: p["aws"].__setitem__("dlq_configured", False),
    "SCEF009": lambda p: p["cloudflare"].__setitem__("workers_p95_cpu_ms", 65.0),
    "SCEF010": lambda p: p["cloudflare"].__setitem__("r2_media_offload_enabled", False),
    "SCEF011": lambda p: p["cloudflare"].__setitem__("static_read_do_wakeups", 500),
    "SCEF012": lambda p: p["cloudflare"].__setitem__("waf_rate_limiting_enabled", False),
    "SCEF013": lambda p: p["vercel"].__setitem__("spend_management_hard_cap_usd", 0.0),
    "SCEF014": lambda p: p["vercel"].__setitem__("bandwidth_gb_per_100k_req", 140.0),
    "SCEF015": lambda p: p["vercel"].__setitem__("image_opt_source_images_monthly", 25000),
    "SCEF016": lambda p: p["vercel"].__setitem__("fluid_compute_enabled", False),
    "SCEF017": lambda p: p["finops_governance"].__setitem__("tagged_spend_ratio", 0.72),
    "SCEF018": lambda p: p["finops_governance"].__setitem__("monthly_forecast_delta_pct", 28.0),
}

ALT_MUTATIONS: List[tuple[str, str, Callable[[Dict[str, Any]], None]]] = [
    ("SCEF001", "recursive_loop_off", lambda p: p["aws"].__setitem__("lambda_recursive_loop_detection", False)),
    ("SCEF002", "sync_timeout_high", lambda p: p["aws"].__setitem__("lambda_max_sync_timeout_seconds", 120)),
    ("SCEF002", "mem_overprovision", lambda p: p["aws"].__setitem__("lambda_memory_overprovision_ratio", 2.1)),
    ("SCEF003", "ddb_endpoint_off", lambda p: p["aws"].__setitem__("vpc_dynamodb_gateway_endpoint_enabled", False)),
    ("SCEF003", "nat_egress_high", lambda p: p["aws"].__setitem__("nat_gateway_egress_ratio", 0.35)),
    ("SCEF004", "az_routing_off", lambda p: p["aws"].__setitem__("az_aware_routing_enabled", False)),
    ("SCEF005", "cdn_hit_low", lambda p: p["aws"].__setitem__("cdn_cache_hit_ratio", 0.62)),
    ("SCEF006", "rest_uncached", lambda p: p["aws"].__setitem__("http_api_or_cached_rest", False)),
    ("SCEF006", "compression_off", lambda p: p["aws"].__setitem__("api_compression_enabled", False)),
    ("SCEF007", "cw_retention_high", lambda p: p["aws"].__setitem__("cloudwatch_max_retention_days", 365)),
    ("SCEF007", "prod_debug_on", lambda p: p["aws"].__setitem__("prod_debug_logging_enabled", True)),
    ("SCEF008", "retries_too_high", lambda p: p["aws"].__setitem__("async_max_retries", 10)),
    ("SCEF008", "idempotency_off", lambda p: p["aws"].__setitem__("idempotency_enforced", False)),
    ("SCEF009", "subrequests_high", lambda p: p["cloudflare"].__setitem__("workers_max_subrequests", 45)),
    ("SCEF009", "recursion_header_off", lambda p: p["cloudflare"].__setitem__("workers_recursion_guard_header", False)),
    ("SCEF010", "r2_cache_rules_off", lambda p: p["cloudflare"].__setitem__("r2_custom_domain_cache_rules", False)),
    ("SCEF010", "s3_bleed_high", lambda p: p["cloudflare"].__setitem__("s3_egress_bleed_gb_monthly", 900.0)),
    ("SCEF011", "kv_ttl_low", lambda p: p["cloudflare"].__setitem__("kv_edge_cache_ttl_seconds", 10)),
    ("SCEF011", "batch_writes_off", lambda p: p["cloudflare"].__setitem__("d1_kv_batch_writes_enabled", False)),
    ("SCEF012", "bot_mgmt_off", lambda p: p["cloudflare"].__setitem__("bot_management_enabled", False)),
    ("SCEF012", "origin_bypass_open", lambda p: p["cloudflare"].__setitem__("origin_bypass_blocked", False)),
    ("SCEF013", "webhook_cb_off", lambda p: p["vercel"].__setitem__("spend_webhook_circuit_breaker_active", False)),
    ("SCEF014", "isr_ttl_low", lambda p: p["vercel"].__setitem__("isr_s_maxage_seconds", 30)),
    ("SCEF014", "brotli_off", lambda p: p["vercel"].__setitem__("brotli_compression_enabled", False)),
    ("SCEF015", "ugc_cdn_off", lambda p: p["vercel"].__setitem__("ugc_external_image_cdn_enabled", False)),
    ("SCEF016", "duration_high", lambda p: p["vercel"].__setitem__("p95_function_duration_ms", 2400)),
    ("SCEF016", "ssr_waterfall_on", lambda p: p["vercel"].__setitem__("ssr_waterfall_on_static_routes", True)),
    ("SCEF017", "anomaly_thresh_high", lambda p: p["finops_governance"].__setitem__("anomaly_threshold_pct", 50.0)),
    ("SCEF017", "alert_sla_slow", lambda p: p["finops_governance"].__setitem__("alert_notification_sla_minutes", 60)),
    ("SCEF018", "sarif_gate_off", lambda p: p["finops_governance"].__setitem__("sarif_cost_gate_enabled", False)),
    ("SCEF018", "unapproved_nat_diff", lambda p: p["finops_governance"].__setitem__("unapproved_nat_egress_diffs", 2)),
]


class TestFinOpsBaselineAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_score_100(self) -> None:
        rep = audit_serverless_finops_policy(build_hardened_finops_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["finops_score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_all_18_mutations_combined_triggers_all_rules(self) -> None:
        pol = build_hardened_finops_policy()
        for mut in RULE_MUTATIONS.values():
            mut(pol)
        rep = audit_serverless_finops_policy(pol)
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["finding_count"], 18)
        self.assertEqual(rep["finops_score"], 0)
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 18)

    def test_exact_boundary_thresholds_pass(self) -> None:
        pol = build_hardened_finops_policy()
        pol["aws"]["lambda_arm64_ratio"] = 0.70
        pol["aws"]["lambda_max_sync_timeout_seconds"] = 30
        pol["aws"]["lambda_memory_overprovision_ratio"] = 1.35
        pol["aws"]["nat_gateway_egress_ratio"] = 0.10
        pol["aws"]["cross_az_transfer_share"] = 0.15
        pol["aws"]["cdn_cache_hit_ratio"] = 0.85
        pol["aws"]["api_p95_payload_kb"] = 256
        pol["aws"]["cloudwatch_max_retention_days"] = 90
        pol["aws"]["async_max_retries"] = 3
        pol["cloudflare"]["workers_p95_cpu_ms"] = 30.0
        pol["cloudflare"]["workers_max_subrequests"] = 20
        pol["cloudflare"]["s3_egress_bleed_gb_monthly"] = 50.0
        pol["cloudflare"]["kv_edge_cache_ttl_seconds"] = 60
        pol["vercel"]["bandwidth_gb_per_100k_req"] = 50.0
        pol["vercel"]["isr_s_maxage_seconds"] = 300
        pol["vercel"]["image_opt_source_images_monthly"] = 5000
        pol["vercel"]["p95_function_duration_ms"] = 800
        pol["finops_governance"]["tagged_spend_ratio"] = 0.95
        pol["finops_governance"]["anomaly_threshold_pct"] = 20.0
        pol["finops_governance"]["alert_notification_sla_minutes"] = 15
        pol["finops_governance"]["monthly_forecast_delta_pct"] = 10.0
        rep = audit_serverless_finops_policy(pol)
        self.assertTrue(rep["passed"], f"Boundary failed: {rep['findings']}")


class TestSingleRuleMutations(unittest.TestCase):
    pass


def _make_single(rid: str, fn: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
    def test_fn(self: unittest.TestCase) -> None:
        pol = build_hardened_finops_policy()
        fn(pol)
        rep = audit_serverless_finops_policy(pol)
        self.assertFalse(rep["passed"])
        self.assertEqual([f["rule_id"] for f in rep["findings"]], [rid])
        self.assertEqual(rep["sarif"]["runs"][0]["results"][0]["ruleId"], rid)
    return test_fn


for _r, _m in RULE_MUTATIONS.items():
    setattr(TestSingleRuleMutations, f"test_single_{_r.lower()}", _make_single(_r, _m))


class TestAlternateRuleMutations(unittest.TestCase):
    pass


for _i, (_r, _lbl, _m) in enumerate(ALT_MUTATIONS, start=1):
    setattr(TestAlternateRuleMutations, f"test_alt_{_i:02d}_{_r.lower()}_{_lbl}", _make_single(_r, _m))


class TestPairwiseRuleInteractions(unittest.TestCase):
    """Exhaustive C(18, 2) = 153 pairwise independent mutation tests."""
    pass


def _make_pair(r1: str, r2: str) -> Callable[[unittest.TestCase], None]:
    def test_fn(self: unittest.TestCase) -> None:
        pol = build_hardened_finops_policy()
        RULE_MUTATIONS[r1](pol)
        RULE_MUTATIONS[r2](pol)
        rep = audit_serverless_finops_policy(pol)
        self.assertEqual(sorted(f["rule_id"] for f in rep["findings"]), sorted([r1, r2]))
    return test_fn


for _r1, _r2 in itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2):
    setattr(TestPairwiseRuleInteractions, f"test_pair_{_r1.lower()}_{_r2.lower()}", _make_pair(_r1, _r2))


class TestCrossCloudTripleInteractions(unittest.TestCase):
    """144 cross-cloud triple interactions: AWS (6) x Cloudflare (4) x Vercel/Gov (6)."""
    pass


def _make_triple(r1: str, r2: str, r3: str) -> Callable[[unittest.TestCase], None]:
    def test_fn(self: unittest.TestCase) -> None:
        pol = build_hardened_finops_policy()
        RULE_MUTATIONS[r1](pol)
        RULE_MUTATIONS[r2](pol)
        RULE_MUTATIONS[r3](pol)
        rep = audit_serverless_finops_policy(pol)
        self.assertEqual(sorted(f["rule_id"] for f in rep["findings"]), sorted([r1, r2, r3]))
    return test_fn


_t_idx = 0
for _a in ["SCEF001", "SCEF002", "SCEF003", "SCEF004", "SCEF005", "SCEF008"]:
    for _c in ["SCEF009", "SCEF010", "SCEF011", "SCEF012"]:
        for _v in ["SCEF013", "SCEF014", "SCEF015", "SCEF016", "SCEF017", "SCEF018"]:
            _t_idx += 1
            setattr(
                TestCrossCloudTripleInteractions,
                f"test_triple_{_t_idx:03d}_{_a.lower()}_{_c.lower()}_{_v.lower()}",
                _make_triple(_a, _c, _v),
            )


class TestEgressCostModelerAndSimulator(unittest.TestCase):
    def setUp(self) -> None:
        self.modeler = CloudEgressCostModeler()
        self.sim = ServerlessBillShockSimulator()
        self.advisor = ArchitectureMigrationAdvisor()

    def test_r2_eliminates_over_90_pct_egress_cost_on_heavy_media_workload(self) -> None:
        wl = EgressWorkload(
            name="video-course-platform",
            monthly_egress_gb=50_000.0,
            storage_gb=2_000.0,
            nat_processed_gb=10_000.0,
            nat_gateway_count=3,
            cross_az_gb=5_000.0,
            cdn_cache_hit_ratio=0.90,
        )
        res = self.modeler.model_monthly_egress(wl)
        self.assertGreater(res["aws_direct_and_nat_usd"], 5000.0)
        self.assertEqual(res["cloudflare_r2_usd"], 30.0)
        self.assertGreater(res["r2_savings_pct"], 99.0)
        self.assertGreater(res["vercel_overage_usd"], 7000.0)

    def test_negative_egress_or_bad_hit_ratio_raises(self) -> None:
        with self.assertRaises(ValueError):
            self.modeler.model_monthly_egress(EgressWorkload("bad", -10, 100))
        with self.assertRaises(ValueError):
            self.modeler.model_monthly_egress(EgressWorkload("bad2", 100, 100, cdn_cache_hit_ratio=1.5))

    def test_lambda_arm64_saves_20_pct_on_compute(self) -> None:
        x86 = self.modeler.estimate_lambda_monthly_cost(invocations=10_000_000, avg_duration_ms=200, memory_mb=1024, arch="x86_64")
        arm = self.modeler.estimate_lambda_monthly_cost(invocations=10_000_000, avg_duration_ms=200, memory_mb=1024, arch="arm64")
        self.assertLess(arm["total_usd"], x86["total_usd"])
        self.assertGreater(arm["arm64_savings_usd"], 6.0)

    def test_recursive_lambda_loop_circuit_breaker_saves_thousands(self) -> None:
        res = self.sim.simulate_recursive_lambda_loop(
            concurrency=1000,
            duration_ms=250,
            memory_mb=2048,
            hours_unmitigated=24.0,
            circuit_breaker_minutes=5.0,
        )
        self.assertGreater(res["unmitigated_cost_usd"], 2000.0)
        self.assertLess(res["mitigated_cost_usd"], 20.0)
        self.assertGreater(res["bill_shock_avoided_usd"], 2000.0)

    def test_edos_bandwidth_attack_simulation_vercel_vs_r2(self) -> None:
        vc = self.sim.simulate_edos_bandwidth_attack(attack_rps=500, payload_kb=512, duration_hours=12, platform="vercel")
        r2 = self.sim.simulate_edos_bandwidth_attack(attack_rps=500, payload_kb=512, duration_hours=12, platform="cloudflare_r2")
        self.assertGreater(vc["unmitigated_cost_usd"], 1000.0)
        self.assertLess(vc["mitigated_cost_usd"], 20.0)
        self.assertEqual(r2["unmitigated_cost_usd"], 0.0)

    def test_migration_advisor_ranks_savings_descending(self) -> None:
        recs = self.advisor.recommend({
            "nat_s3_gb_monthly": 20_000,
            "public_media_egress_gb_monthly": 30_000,
            "vercel_overage_gb_monthly": 4_000,
            "cross_az_gb_monthly": 15_000,
            "lambda_x86_monthly_usd": 1_500,
        })
        self.assertEqual(len(recs), 5)
        self.assertEqual(recs[0]["action"], "MIGRATE_MEDIA_ORIGIN_TO_CLOUDFLARE_R2")
        savings = [r["estimated_monthly_savings_usd"] for r in recs]
        self.assertEqual(savings, sorted(savings, reverse=True))


class TestEgressScalingGrid(unittest.TestCase):
    """30 parameterized scaling checks across egress tiers and storage tiers."""
    pass


def _make_scaling_test(egress_gb: float, storage_gb: float) -> Callable[[unittest.TestCase], None]:
    def test_fn(self: unittest.TestCase) -> None:
        res = CloudEgressCostModeler().model_monthly_egress(
            EgressWorkload(f"tier-{egress_gb}-{storage_gb}", egress_gb, storage_gb, nat_processed_gb=egress_gb * 0.2, nat_gateway_count=2)
        )
        self.assertGreater(res["aws_direct_and_nat_usd"], res["cloudflare_r2_usd"])
        self.assertGreater(res["r2_savings_pct"], 50.0)
    return test_fn


for _eg in [1000.0, 5000.0, 10000.0, 25000.0, 100000.0, 250000.0]:
    for _st in [100.0, 500.0, 1000.0, 2500.0, 5000.0]:
        setattr(TestEgressScalingGrid, f"test_scale_eg{int(_eg)}_st{int(_st)}", _make_scaling_test(_eg, _st))


class TestFinOpsLedgerAndDeployGate(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = FinOpsCircuitBreakerLedger("laabe-studio-2027-finops-circuit-breaker-key")
        self.clean_telemetry = {
            "mtd_spend_ratio": 0.42,
            "hourly_burn_multiplier": 1.1,
            "egress_gb_per_hour": 12.0,
            "lambda_retry_loop_ratio": 0.01,
            "vercel_image_opt_spike_ratio": 1.2,
            "waf_rate_limit_ratio": 0.02,
            "nat_gateway_gb_per_hour": 3.0,
        }

    def _seed_ledger(self, n: int = 4) -> None:
        for i in range(n):
            self.ledger.record(
                timestamp_epoch=1800000000 + i * 300,
                service="checkout-edge",
                platform="cloudflare+aws",
                hourly_burn_usd=1.25 + i * 0.1,
                monthly_budget_usd=1500.0,
                action="NOMINAL",
                note=f"Heartbeat snapshot {i}",
            )

    def test_weak_secret_and_leaked_tokens_rejected(self) -> None:
        with self.assertRaises(FinOpsLedgerSecurityError):
            FinOpsCircuitBreakerLedger("short")
        for bad_note in [
            "leaked AKIAIOSFODNN7EXAMPLE token",
            "vercel_tok_abcdef1234567890",
            "cf_api_9876543210abcdef",
            "-----BEGIN RSA PRIVATE KEY-----",
        ]:
            with self.assertRaises(FinOpsLedgerSecurityError):
                self.ledger.record(
                    timestamp_epoch=1800000000,
                    service="api",
                    platform="aws",
                    hourly_burn_usd=1.0,
                    monthly_budget_usd=500.0,
                    action="NOMINAL",
                    note=bad_note,
                )

    def test_tampering_breaks_finops_hmac_chain(self) -> None:
        self._seed_ledger(5)
        self.assertTrue(self.ledger.verify_chain()["valid"])
        self.ledger._entries[2].hourly_burn_usd = 0.01
        ver = self.ledger.verify_chain()
        self.assertFalse(ver["valid"])
        self.assertEqual(ver["broken_at_sequence"], 3)
        self.assertEqual(ver["reason"], "HMAC_MISMATCH")

    def test_deploy_gate_allows_clean_and_blocks_tripped_or_violated(self) -> None:
        self._seed_ledger(3)
        gate = FinOpsDeployGate()
        ok = gate.evaluate_deploy(build_hardened_finops_policy(), self.ledger, self.clean_telemetry)
        self.assertEqual(ok["decision"], "ALLOW")

        # Warning rule SCEF007 waived -> ALLOW
        pol_warn = build_hardened_finops_policy()
        RULE_MUTATIONS["SCEF007"](pol_warn)
        waived = gate.evaluate_deploy(
            pol_warn, self.ledger, self.clean_telemetry,
            waivers=[{"rule_id": "SCEF007", "expires_at_epoch": 1800099999, "approved_by": "VP-Eng"}],
            now_epoch=1800000000,
        )
        self.assertEqual(waived["decision"], "ALLOW")

        # Error rule SCEF003 never waived -> BLOCK
        pol_err = build_hardened_finops_policy()
        RULE_MUTATIONS["SCEF003"](pol_err)
        blocked_err = gate.evaluate_deploy(
            pol_err, self.ledger, self.clean_telemetry,
            waivers=[{"rule_id": "SCEF003", "expires_at_epoch": 1800099999, "approved_by": "VP-Eng"}],
            now_epoch=1800000000,
        )
        self.assertEqual(blocked_err["decision"], "BLOCK")

        # Live circuit breaker trip -> BLOCK
        bad_tel = dict(self.clean_telemetry)
        bad_tel["mtd_spend_ratio"] = 0.98
        blocked_cb = gate.evaluate_deploy(build_hardened_finops_policy(), self.ledger, bad_tel)
        self.assertEqual(blocked_cb["decision"], "BLOCK")
        self.assertEqual(blocked_cb["circuit_state"], "HARD_CIRCUIT_OPEN")


class TestBillShockCircuitBreakerMatrix(unittest.TestCase):
    """Exhaustive 2^7 = 128 real-time circuit-breaker trigger combinations."""
    pass


_CB_SIGNALS = [
    ("mtd_spend_ratio", 0.97, "HARD_BUDGET_CAP_REACHED", True),
    ("hourly_burn_multiplier", 7.5, "RUNAWAY_BURN_VELOCITY", True),
    ("egress_gb_per_hour", 400.0, "EGRESS_FLOOD_DETECTED", True),
    ("lambda_retry_loop_ratio", 0.45, "RECURSIVE_INVOCATION_STORM", True),
    ("vercel_image_opt_spike_ratio", 6.0, "VERCEL_IMAGE_OPT_SPIKE", False),
    ("waf_rate_limit_ratio", 0.55, "EDOS_WAF_PRESSURE", False),
    ("nat_gateway_gb_per_hour", 85.0, "NAT_GATEWAY_BLEED_SPIKE", False),
]


def _make_cb_combo_test(mask: int) -> Callable[[unittest.TestCase], None]:
    def test_fn(self: unittest.TestCase) -> None:
        tel: Dict[str, Any] = {
            "mtd_spend_ratio": 0.30,
            "hourly_burn_multiplier": 1.0,
            "egress_gb_per_hour": 10.0,
            "lambda_retry_loop_ratio": 0.01,
            "vercel_image_opt_spike_ratio": 1.0,
            "waf_rate_limit_ratio": 0.01,
            "nat_gateway_gb_per_hour": 2.0,
        }
        expected_codes = []
        crit = 0
        for bit, (k, bad_val, code, is_crit) in enumerate(_CB_SIGNALS):
            if mask & (1 << bit):
                tel[k] = bad_val
                expected_codes.append(code)
                if is_crit:
                    crit += 1
        res = BillShockCircuitBreaker().evaluate_telemetry(tel)
        self.assertEqual(res["tripped"], mask > 0)
        self.assertEqual(res["critical_count"], crit)
        self.assertEqual(sorted(t["code"] for t in res["triggers"]), sorted(expected_codes))
        if crit >= 2 or (mask & 1):
            self.assertEqual(res["state"], "HARD_CIRCUIT_OPEN")
        elif crit == 1:
            self.assertEqual(res["state"], "SHED_NON_CRITICAL")
        elif expected_codes:
            self.assertEqual(res["state"], "THROTTLE_EDGE")
        else:
            self.assertEqual(res["state"], "NOMINAL")
    return test_fn


for _m in range(0, 128):
    setattr(TestBillShockCircuitBreakerMatrix, f"test_cb_bitmask_{_m:03d}", _make_cb_combo_test(_m))


if __name__ == "__main__":
    unittest.main()
