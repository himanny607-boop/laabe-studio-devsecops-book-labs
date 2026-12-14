#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 371 Companion Lab (Lab #138) — 623 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from cardinality_budget_and_tail_sampling_engine import (
    CardinalityBudgetExceededError,
    ObservabilityCostCalculator,
    SeriesCardinalityGuard,
    TailBasedTraceSampler,
    TraceSpanSummary,
)
from observability_attestation_ledger_and_gate import (
    ObservabilityAttestationLedger,
    ObservabilityDriftMonitor,
    ObservabilityReleaseGate,
    ObservabilitySecurityError,
    contains_sensitive_observability_secret,
)
from observability_finops_policy_auditor import (
    RULE_CATALOG,
    audit_observability_finops_policy,
    build_hardened_observability_finops_policy,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "OBSF001": lambda p: p["cardinality_guardrails"].__setitem__("drop_unbounded_pod_uid_labels", False),
    "OBSF002": lambda p: p["cardinality_guardrails"].__setitem__("max_unique_series_per_metric", 95000),
    "OBSF003": lambda p: p["cardinality_guardrails"].__setitem__("disallow_user_id_in_metric_tags", False),
    "OBSF004": lambda p: p["cardinality_guardrails"].__setitem__("histogram_bucket_cap_le_12", False),
    "OBSF005": lambda p: p["cardinality_guardrails"].__setitem__("prometheus_relabel_drop_regex_enabled", False),
    "OBSF006": lambda p: p["otel_and_sampling"].__setitem__("tail_based_sampling_enabled", False),
    "OBSF007": lambda p: p["otel_and_sampling"].__setitem__("always_sample_errors_and_slow_traces", False),
    "OBSF008": lambda p: p["otel_and_sampling"].__setitem__("healthy_trace_sample_rate_pct", 80.0),
    "OBSF009": lambda p: p["otel_and_sampling"].__setitem__("otel_collector_batch_compression_zstd", False),
    "OBSF010": lambda p: p["otel_and_sampling"].__setitem__("drop_healthcheck_and_metrics_spans", False),
    "OBSF011": lambda p: p["log_and_metric_tiering"].__setitem__("log_exclusion_filters_enabled", False),
    "OBSF012": lambda p: p["log_and_metric_tiering"].__setitem__("hot_index_retention_max_days", 90),
    "OBSF013": lambda p: p["log_and_metric_tiering"].__setitem__("cold_archive_object_storage_enabled", False),
    "OBSF014": lambda p: p["log_and_metric_tiering"].__setitem__("pii_pan_token_scrubbing_at_collector", False),
    "OBSF015": lambda p: p["log_and_metric_tiering"].__setitem__("recording_rules_for_dashboards", False),
    "OBSF016": lambda p: p["finops_governance"].__setitem__("team_cost_allocation_tag_required", False),
    "OBSF017": lambda p: p["finops_governance"].__setitem__("anomaly_spend_circuit_breaker_enabled", False),
    "OBSF018": lambda p: p["finops_governance"].__setitem__("monthly_budget_forecast_alert_pct", 99),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "cardinality_growth_pct": lambda t: t.__setitem__("cardinality_growth_pct", 42.0),
    "untagged_spend_pct": lambda t: t.__setitem__("untagged_spend_pct", 11.5),
    "tail_sampler_drop_error_count": lambda t: t.__setitem__("tail_sampler_drop_error_count", 3),
    "collector_queue_utilization_pct": lambda t: t.__setitem__("collector_queue_utilization_pct", 94.0),
    "log_index_daily_gb": lambda t: t.__setitem__("log_index_daily_gb", 680.0),
    "pii_leak_events": lambda t: t.__setitem__("pii_leak_events", 1),
    "monthly_burn_pace_pct": lambda t: t.__setitem__("monthly_burn_pace_pct", 138.0),
}


class TestPolicyBaseline(unittest.TestCase):
    def test_hardened_baseline_passes_100(self) -> None:
        rep = audit_observability_finops_policy(build_hardened_observability_finops_policy())
        self.assertTrue(rep["passed"])
        self.assertFalse(rep["blocking_failed"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_empty_policy_fails_all_18(self) -> None:
        rep = audit_observability_finops_policy({})
        self.assertFalse(rep["passed"])
        self.assertTrue(rep["blocking_failed"])
        self.assertEqual(rep["failed_rules"], 18)
        self.assertEqual(rep["score"], 0)


class TestRuleCatalogSingleAndPairwise(unittest.TestCase):
    pass


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_observability_finops_policy()
            mut(p)
            rep = audit_observability_finops_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, [f["rule_id"] for f in rep["findings"]])
            self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 1)
        return _t
    setattr(TestRuleCatalogSingleAndPairwise, f"test_single_{_rid}", _mk_single())

for _idx, (_r1, _r2) in enumerate(itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2), start=1):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_observability_finops_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            rep = audit_observability_finops_policy(p)
            self.assertEqual(rep["failed_rules"], 2)
            self.assertEqual({f["rule_id"] for f in rep["findings"]}, {r1, r2})
        return _t
    setattr(TestRuleCatalogSingleAndPairwise, f"test_pair_{_idx:03d}_{_r1}_{_r2}", _mk_pair())


class TestCardinalitySamplerAndCost(unittest.TestCase):
    def test_cardinality_guard_rejects_high_card_labels_and_caps_series(self) -> None:
        guard = SeriesCardinalityGuard(max_series_per_metric=3)
        with self.assertRaises(CardinalityBudgetExceededError):
            guard.ingest("http_requests_total", {"route": "/checkout", "user_id": "u_999"}, strict=True)
        self.assertTrue(guard.ingest("http_requests_total", {"route": "/a", "status": "200"}))
        self.assertTrue(guard.ingest("http_requests_total", {"route": "/b", "status": "200"}))
        self.assertTrue(guard.ingest("http_requests_total", {"route": "/c", "status": "200"}))
        self.assertFalse(guard.ingest("http_requests_total", {"route": "/d", "status": "200"}))
        self.assertEqual(guard.active_series("http_requests_total"), 3)
        self.assertEqual(guard.top_cardinality_culprits("http_requests_total")[0][0], "route")

    def test_tail_sampler_preserves_errors_slow_vip_and_drops_health(self) -> None:
        sampler = TailBasedTraceSampler(healthy_sample_pct=5.0, slow_threshold_ms=500.0)
        self.assertEqual(sampler.decide(TraceSpanSummary("t1", "api", "/healthz", "OK", 2.0)), ("DROP", "noisy_health_route"))
        self.assertEqual(sampler.decide(TraceSpanSummary("t2", "api", "/pay", "ERROR", 12.0)), ("KEEP", "error_trace_100pct"))
        self.assertEqual(sampler.decide(TraceSpanSummary("t3", "api", "/pay", "OK", 920.0)), ("KEEP", "slow_tail_latency"))
        self.assertEqual(sampler.decide(TraceSpanSummary("t4", "api", "/pay", "OK", 25.0, vip_tenant=True)), ("KEEP", "vip_tenant_sla"))

    def test_finops_calculator_achieves_65pct_plus_savings(self) -> None:
        calc = ObservabilityCostCalculator()
        rep = calc.evaluate_monthly_finops(custom_series_count=200_000, daily_log_gb=400.0, monthly_spans_millions=8000.0)
        self.assertGreaterEqual(rep["savings_pct"], 65.0)
        self.assertGreater(rep["annual_savings_usd"], 100_000.0)


for _idx, (_series, _gb, _spans) in enumerate(
    [(50_000, 80.0, 1200.0), (120_000, 220.0, 3500.0), (250_000, 500.0, 9000.0), (400_000, 900.0, 15000.0),
     (750_000, 1400.0, 24000.0), (1_000_000, 2000.0, 35000.0), (1_500_000, 3200.0, 50000.0), (2_500_000, 5000.0, 80000.0)],
    start=1,
):
    def _mk_cost(s: int = _series, g: float = _gb, sp: float = _spans):
        def _t(self: unittest.TestCase) -> None:
            rep = ObservabilityCostCalculator().evaluate_monthly_finops(s, g, sp)
            self.assertGreaterEqual(rep["savings_pct"], 65.0)
            self.assertLess(rep["optimized_total_usd"], rep["baseline_total_usd"])
        return _t
    setattr(TestCardinalitySamplerAndCost, f"test_finops_scale_matrix_{_idx:02d}", _mk_cost())


class TestAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "cardinality_growth_pct": 2.5,
            "untagged_spend_pct": 0.4,
            "tail_sampler_drop_error_count": 0,
            "collector_queue_utilization_pct": 38.0,
            "log_index_daily_gb": 95.0,
            "pii_leak_events": 0,
            "monthly_burn_pace_pct": 84.0,
        }

    def test_attestation_chain_and_secret_blocker(self) -> None:
        led = ObservabilityAttestationLedger("centennial_obs_finops_hmac_key_2027")
        led.append("finops-bot", "apply_relabel", {"version": "v2.38.0"})
        led.append("gate", "verify", {"tests": 625})
        self.assertTrue(led.verify_chain())
        with self.assertRaises(ObservabilitySecurityError):
            led.append("bad-bot", "leak", {"token": "dd_api_1234567890abcdef1234"})
        self.assertTrue(contains_sensitive_observability_secret("glsa_abcdef1234567890_secret"))

    def test_healthy_gate_approves(self) -> None:
        res = ObservabilityReleaseGate().evaluate(build_hardened_observability_finops_policy(), self.healthy_tel, 69.5)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = ObservabilityDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

# 10 error rules x 2 scale tiers x 21 drift pairs -> slice 430? 10*2*21 = 420 + 10 extra = 430 -> total 625 tests!
ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [100_000, 500_000], DRIFT_PAIRS), 420))
# Add 10 low-savings stress tests -> 430 stress tests total -> 2 + 18 + 153 + 3 + 8 + 2 + 7 + 430 + 2 = 625 tests
for _idx, (_rid, _series, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, ser: int = _series, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_observability_finops_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            calc = ObservabilityCostCalculator().evaluate_monthly_finops(ser, 300.0, 5000.0)
            gate = ObservabilityReleaseGate().evaluate(p, tel, calc["savings_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestAttestationDriftAndGate, f"test_integrated_finops_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES, start=1):
    def _mk_low_sav(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_observability_finops_policy()
            RULE_MUTATIONS[rid](p)
            gate = ObservabilityReleaseGate().evaluate(p, self.healthy_tel, 32.0)
            self.assertFalse(gate["approved"])
            self.assertIn("savings_pct_below_50", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestAttestationDriftAndGate, f"test_low_savings_gate_blocks_{_idx:02d}", _mk_low_sav())


if __name__ == "__main__":
    unittest.main()
