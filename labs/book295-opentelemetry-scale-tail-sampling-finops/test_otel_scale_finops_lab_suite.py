#!/usr/bin/env python3
"""
Book295 Zero-Dependency Test Suite -- 310 Independent Unit Tests (100th Open-Source Book Lab Milestone).
Covers OTL001-OTL018 + SARIF 2.1.0, TraceID Consistent Hashing, Composite Tail Sampling,
Metric Cardinality Governance, Collector Memory Backpressure, PII Redaction, FinOps Showback,
Multi-Window SLO Burn Rates, and HMAC-SHA256 Audit Chaining.
"""
from __future__ import annotations

import json
import unittest

from otel_scale_finops_auditor import (
    RULES_META,
    audit_otel_config,
    compute_readiness_score,
    export_sarif_210,
    hardened_reference_config,
)
from tail_sampling_and_cardinality_engine import (
    CollectorMemoryBackpressureGovernor,
    CompositeTailSamplingEngine,
    ConsistentHashTraceRouter,
    MetricCardinalityGovernor,
    TraceSpan,
)
from telemetry_finops_and_pii_engine import (
    ObservabilityFinOpsCalculator,
    SLOBurnRateEngine,
    TelemetryAuditChain,
    TelemetryPIIRedactor,
    _luhn_valid,
)


def _mut(replacements: dict[str, str]) -> str:
    cfg = hardened_reference_config()
    for old, new in replacements.items():
        assert old in cfg, f"Missing anchor {old}"
        cfg = cfg.replace(old, new, 1)
    return cfg


class TestOTLStaticAuditorAndSARIF(unittest.TestCase):
    def test_001_hardened_reference_zero_findings(self) -> None:
        findings = audit_otel_config(hardened_reference_config(), "prod/otel.yaml")
        self.assertEqual(findings, [])
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_002_rules_meta_complete_18(self) -> None:
        self.assertEqual(len(RULES_META), 18)
        for i in range(1, 19):
            self.assertIn(f"OTL{i:03d}", RULES_META)

    def test_003_sarif_210_schema_valid(self) -> None:
        bad = _mut({"insecure: false": "insecure: true", "compression: zstd": "compression: none"})
        findings = audit_otel_config(bad, "bad/otel.yaml")
        sarif = export_sarif_210(findings, "bad/otel.yaml")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        rids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("OTL003", rids)
        self.assertIn("OTL012", rids)
        json.dumps(sarif)

    def test_004_empty_config_triggers_multiple_rules(self) -> None:
        findings = audit_otel_config("", "empty.yaml")
        sc = compute_readiness_score(findings)
        self.assertTrue(sc["release_blocked"])
        self.assertEqual(sc["grade"], "F")
        self.assertGreaterEqual(len(findings), 12)

    def test_005_otl001_hardcoded_api_key(self) -> None:
        cfg = _mut({"api_key: ${env:OTEL_BACKEND_TOKEN}": "api_key: dd_live_1234567890abcdef1234"})
        self.assertIn("OTL001", {f.rule_id for f in audit_otel_config(cfg)})

    def test_006_otl001_hardcoded_sk_token(self) -> None:
        cfg = _mut({"api_key: ${env:OTEL_BACKEND_TOKEN}": "token: sk-proj1234567890abcdef"})
        self.assertIn("OTL001", {f.rule_id for f in audit_otel_config(cfg)})

    def test_007_otl001_hardcoded_aws_key(self) -> None:
        cfg = _mut({"api_key: ${env:OTEL_BACKEND_TOKEN}": "key: AKIAIOSFODNN7EXAMPLE"})
        self.assertIn("OTL001", {f.rule_id for f in audit_otel_config(cfg)})

    def test_008_otl001_bearer_literal(self) -> None:
        cfg = _mut({"api_key: ${env:OTEL_BACKEND_TOKEN}": "authorization: Bearer abcdef1234567890xyz"})
        self.assertIn("OTL001", {f.rule_id for f in audit_otel_config(cfg)})

    def test_009_otl001_env_ref_safe(self) -> None:
        cfg = _mut({"api_key: ${env:OTEL_BACKEND_TOKEN}": "authorization: Bearer ${env:OTEL_AUTH}"})
        self.assertNotIn("OTL001", {f.rule_id for f in audit_otel_config(cfg)})

    def test_010_otl002_missing_memory_limiter(self) -> None:
        cfg = _mut({"memory_limiter: true": "# removed"})
        self.assertIn("OTL002", {f.rule_id for f in audit_otel_config(cfg)})

    def test_011_otl002_spike_exceeds_limit(self) -> None:
        cfg = _mut({"spike_limit_mib: 1024": "spike_limit_mib: 5000"})
        self.assertIn("OTL002", {f.rule_id for f in audit_otel_config(cfg)})

    def test_012_otl002_zero_limit_mib(self) -> None:
        cfg = _mut({"limit_mib: 4096": "limit_mib: 0"})
        self.assertIn("OTL002", {f.rule_id for f in audit_otel_config(cfg)})

    def test_013_otl003_insecure_true(self) -> None:
        cfg = _mut({"insecure: false": "insecure: true"})
        self.assertIn("OTL003", {f.rule_id for f in audit_otel_config(cfg)})

    def test_014_otl003_external_http(self) -> None:
        cfg = _mut({"endpoint: https://otlp.observability.internal:4317": "endpoint: http://otlp.vendor.example:4318"})
        self.assertIn("OTL003", {f.rule_id for f in audit_otel_config(cfg)})

    def test_015_otl003_localhost_http_allowed(self) -> None:
        cfg = _mut({"endpoint: https://otlp.observability.internal:4317": "endpoint: http://127.0.0.1:4318"})
        self.assertNotIn("OTL003", {f.rule_id for f in audit_otel_config(cfg)})

    def test_016_otl004_batch_too_small(self) -> None:
        cfg = _mut({"send_batch_size: 4096": "send_batch_size: 64"})
        self.assertIn("OTL004", {f.rule_id for f in audit_otel_config(cfg)})

    def test_017_otl004_batch_too_large(self) -> None:
        cfg = _mut({"send_batch_size: 4096": "send_batch_size: 99999"})
        self.assertIn("OTL004", {f.rule_id for f in audit_otel_config(cfg)})

    def test_018_otl004_batch_timeout_high(self) -> None:
        cfg = _mut({"batch_timeout_seconds: 5": "batch_timeout_seconds: 60"})
        self.assertIn("OTL004", {f.rule_id for f in audit_otel_config(cfg)})

    def test_019_otl004_batch_bounds_ok(self) -> None:
        for sz in (256, 8192, 65536):
            cfg = _mut({"send_batch_size: 4096": f"send_batch_size: {sz}"})
            self.assertNotIn("OTL004", {f.rule_id for f in audit_otel_config(cfg)})

    def test_020_otl005_tail_sampling_disabled(self) -> None:
        cfg = _mut({"tail_sampling_enabled: true": "tail_sampling_enabled: false"})
        self.assertIn("OTL005", {f.rule_id for f in audit_otel_config(cfg)})

    def test_021_otl006_decision_wait_too_low(self) -> None:
        cfg = _mut({"decision_wait_seconds: 10": "decision_wait_seconds: 1"})
        self.assertIn("OTL006", {f.rule_id for f in audit_otel_config(cfg)})

    def test_022_otl006_decision_wait_too_high(self) -> None:
        cfg = _mut({"decision_wait_seconds: 10": "decision_wait_seconds: 120"})
        self.assertIn("OTL006", {f.rule_id for f in audit_otel_config(cfg)})

    def test_023_otl006_num_traces_excessive(self) -> None:
        cfg = _mut({"num_traces: 100000": "num_traces: 900000"})
        self.assertIn("OTL006", {f.rule_id for f in audit_otel_config(cfg)})

    def test_024_otl006_num_traces_too_small(self) -> None:
        cfg = _mut({"num_traces: 100000": "num_traces: 100"})
        self.assertIn("OTL006", {f.rule_id for f in audit_otel_config(cfg)})

    def test_025_otl007_missing_loadbalancing(self) -> None:
        cfg = _mut({"loadbalancing: true": "# no lb"})
        self.assertIn("OTL007", {f.rule_id for f in audit_otel_config(cfg)})

    def test_026_otl007_wrong_routing_key(self) -> None:
        cfg = _mut({"routing_key: traceID": "routing_key: service"})
        self.assertIn("OTL007", {f.rule_id for f in audit_otel_config(cfg)})

    def test_027_otl008_user_id_label(self) -> None:
        cfg = _mut({"metric_allowed_labels: [service, env, region, http_route, status_class]": "metric_allowed_labels: [service, user_id]"})
        self.assertIn("OTL008", {f.rule_id for f in audit_otel_config(cfg)})

    def test_028_otl008_request_id_and_email(self) -> None:
        cfg = _mut({"metric_allowed_labels: [service, env, region, http_route, status_class]": "metric_allowed_labels: [request_id, email]"})
        self.assertIn("OTL008", {f.rule_id for f in audit_otel_config(cfg)})

    def test_029_otl008_ip_address_and_uuid(self) -> None:
        cfg = _mut({"metric_allowed_labels: [service, env, region, http_route, status_class]": "metric_allowed_labels: [ip_address, uuid]"})
        self.assertIn("OTL008", {f.rule_id for f in audit_otel_config(cfg)})

    def test_030_otl009_cardinality_too_high(self) -> None:
        cfg = _mut({"metric_cardinality_limit: 5000": "metric_cardinality_limit: 200000"})
        self.assertIn("OTL009", {f.rule_id for f in audit_otel_config(cfg)})

    def test_031_otl009_cardinality_too_low(self) -> None:
        cfg = _mut({"metric_cardinality_limit: 5000": "metric_cardinality_limit: 50"})
        self.assertIn("OTL009", {f.rule_id for f in audit_otel_config(cfg)})

    def test_032_otl010_pii_redaction_false(self) -> None:
        cfg = _mut({"pii_redaction_enabled: true": "pii_redaction_enabled: false"})
        self.assertIn("OTL010", {f.rule_id for f in audit_otel_config(cfg)})

    def test_033_otl010_allow_all_keys_true(self) -> None:
        cfg = _mut({"allow_all_keys: false": "allow_all_keys: true"})
        self.assertIn("OTL010", {f.rule_id for f in audit_otel_config(cfg)})

    def test_034_otl011_queue_size_excessive(self) -> None:
        cfg = _mut({"queue_size: 10000": "queue_size: 250000"})
        self.assertIn("OTL011", {f.rule_id for f in audit_otel_config(cfg)})

    def test_035_otl011_retry_disabled(self) -> None:
        cfg = _mut({"retry_on_failure: true": "retry_on_failure: false"})
        self.assertIn("OTL011", {f.rule_id for f in audit_otel_config(cfg)})

    def test_036_otl012_compression_none(self) -> None:
        cfg = _mut({"compression: zstd": "compression: none"})
        self.assertIn("OTL012", {f.rule_id for f in audit_otel_config(cfg)})

    def test_037_otl012_compression_gzip_ok(self) -> None:
        cfg = _mut({"compression: zstd": "compression: gzip"})
        self.assertNotIn("OTL012", {f.rule_id for f in audit_otel_config(cfg)})

    def test_038_otl013_attr_len_too_high(self) -> None:
        cfg = _mut({"max_attribute_length: 1024": "max_attribute_length: 16384"})
        self.assertIn("OTL013", {f.rule_id for f in audit_otel_config(cfg)})

    def test_039_otl013_attr_len_too_low(self) -> None:
        cfg = _mut({"max_attribute_length: 1024": "max_attribute_length: 16"})
        self.assertIn("OTL013", {f.rule_id for f in audit_otel_config(cfg)})

    def test_040_otl014_debug_exporter_enabled(self) -> None:
        cfg = _mut({"debug_exporter_enabled: false": "debug_exporter_enabled: true"})
        self.assertIn("OTL014", {f.rule_id for f in audit_otel_config(cfg)})

    def test_041_otl014_verbosity_detailed(self) -> None:
        cfg = _mut({"verbosity: normal": "verbosity: detailed"})
        self.assertIn("OTL014", {f.rule_id for f in audit_otel_config(cfg)})

    def test_042_otl015_health_check_disabled(self) -> None:
        cfg = _mut({"health_check_enabled: true": "health_check_enabled: false"})
        self.assertIn("OTL015", {f.rule_id for f in audit_otel_config(cfg)})

    def test_043_otl015_self_telemetry_disabled(self) -> None:
        cfg = _mut({"self_telemetry_enabled: true": "self_telemetry_enabled: false"})
        self.assertIn("OTL015", {f.rule_id for f in audit_otel_config(cfg)})

    def test_044_otl016_missing_service_name(self) -> None:
        cfg = _mut({"resource_attributes: [service.name, deployment.environment, k8s.cluster.name]": "resource_attributes: [deployment.environment]"})
        self.assertIn("OTL016", {f.rule_id for f in audit_otel_config(cfg)})

    def test_045_otl016_missing_deployment_env(self) -> None:
        cfg = _mut({"resource_attributes: [service.name, deployment.environment, k8s.cluster.name]": "resource_attributes: [service.name]"})
        self.assertIn("OTL016", {f.rule_id for f in audit_otel_config(cfg)})

    def test_046_otl017_zero_usd_cap(self) -> None:
        cfg = _mut({"otel_finops_monthly_usd_cap: 15000": "otel_finops_monthly_usd_cap: 0"})
        self.assertIn("OTL017", {f.rule_id for f in audit_otel_config(cfg)})

    def test_047_otl017_zero_gb_cap(self) -> None:
        cfg = _mut({"max_ingest_gb_per_day: 500": "max_ingest_gb_per_day: 0"})
        self.assertIn("OTL017", {f.rule_id for f in audit_otel_config(cfg)})

    def test_048_otl018_hot_retention_too_long(self) -> None:
        cfg = _mut({"hot_retention_days: 30": "hot_retention_days: 365"})
        self.assertIn("OTL018", {f.rule_id for f in audit_otel_config(cfg)})

    def test_049_otl018_cold_archive_false(self) -> None:
        cfg = _mut({"cold_archive_tier: true": "cold_archive_tier: false"})
        self.assertIn("OTL018", {f.rule_id for f in audit_otel_config(cfg)})

    def test_050_single_medium_finding_grade_a_unblocked(self) -> None:
        cfg = _mut({"compression: zstd": "compression: none"})
        sc = compute_readiness_score(audit_otel_config(cfg))
        self.assertEqual(sc["score"], 95)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])


class TestTailSamplingAndCardinality(unittest.TestCase):
    def test_051_router_deterministic_same_trace_id(self) -> None:
        r = ConsistentHashTraceRouter(["gw-1", "gw-2", "gw-3", "gw-4"])
        target = r.route_trace("4bf92f3577b34da6a3ce929d0e0e4736")
        for _ in range(20):
            self.assertEqual(r.route_trace("4bf92f3577b34da6a3ce929d0e0e4736"), target)

    def test_052_router_spreads_across_all_nodes(self) -> None:
        r = ConsistentHashTraceRouter(["gw-1", "gw-2", "gw-3"])
        hits = {r.route_trace(f"trace-{i:05d}") for i in range(300)}
        self.assertEqual(hits, {"gw-1", "gw-2", "gw-3"})

    def test_053_router_batch_groups_same_trace_together(self) -> None:
        r = ConsistentHashTraceRouter(["gw-a", "gw-b", "gw-c"])
        spans = [{"trace_id": "t-1", "span": i} for i in range(10)]
        buckets = r.route_batch(spans)
        non_empty = [n for n, lst in buckets.items() if lst]
        self.assertEqual(len(non_empty), 1)
        self.assertEqual(len(buckets[non_empty[0]]), 10)

    def test_054_router_add_node_minimal_rebalance(self) -> None:
        r = ConsistentHashTraceRouter(["gw-1", "gw-2", "gw-3", "gw-4"], vnodes=64)
        before = {f"tr-{i}": r.route_trace(f"tr-{i}") for i in range(400)}
        r.add_node("gw-5")
        moved = sum(1 for k, v in before.items() if r.route_trace(k) != v)
        self.assertLess(moved, 180)
        self.assertGreater(moved, 20)

    def test_055_router_remove_node_works(self) -> None:
        r = ConsistentHashTraceRouter(["gw-1", "gw-2"])
        r.remove_node("gw-2")
        self.assertEqual(r.route_trace("abc"), "gw-1")

    def test_056_router_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            ConsistentHashTraceRouter([])
        r = ConsistentHashTraceRouter(["gw-1"])
        with self.assertRaises(ValueError):
            r.remove_node("gw-1")
        with self.assertRaises(ValueError):
            r.route_trace("")

    def test_057_tail_sampler_retains_100pct_error_status(self) -> None:
        ts = CompositeTailSamplingEngine(latency_threshold_ms=500.0, baseline_sample_rate=0.0)
        ts.ingest_span(TraceSpan("tr-err", "s1", "api", 20.0, "OK", 200))
        ts.ingest_span(TraceSpan("tr-err", "s2", "db", 35.0, "ERROR", 200))
        res = ts.evaluate_trace("tr-err")
        self.assertTrue(res["sampled"])
        self.assertEqual(res["policy"], "ERROR_100PCT")

    def test_058_tail_sampler_retains_http_500(self) -> None:
        ts = CompositeTailSamplingEngine(latency_threshold_ms=500.0, baseline_sample_rate=0.0)
        res = ts.evaluate_trace("tr-503", [TraceSpan("tr-503", "s1", "edge", 12.0, "OK", 503)])
        self.assertTrue(res["sampled"])
        self.assertEqual(res["policy"], "ERROR_100PCT")

    def test_059_tail_sampler_retains_slow_trace(self) -> None:
        ts = CompositeTailSamplingEngine(latency_threshold_ms=300.0, baseline_sample_rate=0.0)
        res = ts.evaluate_trace("tr-slow", [TraceSpan("tr-slow", "s1", "pay", 420.0, "OK", 200)])
        self.assertTrue(res["sampled"])
        self.assertEqual(res["policy"], "LATENCY_SLOW_100PCT")

    def test_060_tail_sampler_retains_vip_or_audit(self) -> None:
        ts = CompositeTailSamplingEngine(latency_threshold_ms=500.0, baseline_sample_rate=0.0, vip_tenants={"acme-ent"})
        r1 = ts.evaluate_trace("tr-vip", [TraceSpan("tr-vip", "s1", "api", 10.0, "OK", 200, {"tenant.id": "acme-ent"})])
        r2 = ts.evaluate_trace("tr-aud", [TraceSpan("tr-aud", "s1", "iam", 8.0, "OK", 200, {"audit.critical": True})])
        self.assertTrue(r1["sampled"] and r1["policy"] == "VIP_OR_AUDIT_100PCT")
        self.assertTrue(r2["sampled"] and r2["policy"] == "VIP_OR_AUDIT_100PCT")

    def test_061_tail_sampler_baseline_probabilistic_ratio(self) -> None:
        ts = CompositeTailSamplingEngine(latency_threshold_ms=500.0, baseline_sample_rate=0.10)
        kept = 0
        for i in range(1000):
            r = ts.evaluate_trace(f"norm-trace-{i}", [TraceSpan(f"norm-trace-{i}", "s1", "web", 25.0)])
            if r["sampled"]:
                kept += 1
        self.assertTrue(60 <= kept <= 150)

    def test_062_tail_sampler_memory_shed_drops_baseline_keeps_errors(self) -> None:
        ts = CompositeTailSamplingEngine(latency_threshold_ms=500.0, baseline_sample_rate=1.0)
        ts.memory_shed_mode = True
        r_ok = ts.evaluate_trace("ok1", [TraceSpan("ok1", "s1", "web", 15.0)])
        r_err = ts.evaluate_trace("err1", [TraceSpan("err1", "s1", "web", 15.0, "ERROR", 500)])
        self.assertFalse(r_ok["sampled"])
        self.assertEqual(r_ok["policy"], "MEMORY_SHED_DROP")
        self.assertTrue(r_err["sampled"])

    def test_063_tail_sampler_buffer_eviction(self) -> None:
        ts = CompositeTailSamplingEngine(max_buffered_traces=3)
        for i in range(5):
            ts.ingest_span(TraceSpan(f"t{i}", "s1", "svc", 10.0))
        self.assertEqual(ts.evicted_traces, 2)

    def test_064_tail_sampler_empty_trace(self) -> None:
        ts = CompositeTailSamplingEngine()
        r = ts.evaluate_trace("missing")
        self.assertFalse(r["sampled"])
        self.assertEqual(r["policy"], "EMPTY_TRACE")

    def test_065_cardinality_blocks_known_high_card_keys(self) -> None:
        gov = MetricCardinalityGovernor(max_series_per_metric=100)
        r = gov.record_metric("http_requests_total", {"service": "api", "user_id": "u-99", "request_id": "req-1"})
        self.assertEqual(sorted(r["stripped_keys"]), ["request_id", "user_id"])
        self.assertEqual(r["effective_labels"], {"service": "api"})

    def test_066_cardinality_blocks_uuid_email_ip_values(self) -> None:
        gov = MetricCardinalityGovernor(max_series_per_metric=100)
        r = gov.record_metric(
            "orders_total",
            {"region": "us-east", "k1": "550e8400-e29b-41d4-a716-446655440000", "k2": "ops@example.com", "k3": "10.0.4.21"},
        )
        self.assertEqual(sorted(r["stripped_keys"]), ["k1", "k2", "k3"])
        self.assertEqual(r["effective_labels"], {"region": "us-east"})

    def test_067_cardinality_overflow_bucketing(self) -> None:
        gov = MetricCardinalityGovernor(max_series_per_metric=3)
        for i in range(3):
            r = gov.record_metric("latency_ms", {"route": f"/v1/item/{i}"})
            self.assertFalse(r["overflow"])
        r4 = gov.record_metric("latency_ms", {"route": "/v1/item/999"})
        self.assertTrue(r4["overflow"])
        self.assertEqual(r4["effective_labels"], {"__cardinality__": "__overflow__"})
        self.assertEqual(gov.overflow_events, 1)

    def test_068_cartesian_series_estimator(self) -> None:
        n = MetricCardinalityGovernor.estimate_cartesian_series({"service": 20, "env": 3, "route": 40, "status": 5})
        self.assertEqual(n, 12000)

    def test_069_memory_backpressure_states(self) -> None:
        bp = CollectorMemoryBackpressureGovernor(limit_mib=4096, spike_limit_mib=1024, queue_capacity=1000)
        self.assertEqual(bp.evaluate(2000, 100)["action"], "ALLOW")
        self.assertEqual(bp.evaluate(3100, 100)["action"], "SOFT_THROTTLE")
        self.assertEqual(bp.evaluate(4096, 100)["action"], "HARD_REFUSE_429")
        self.assertEqual(bp.evaluate(1500, 1000, True)["action"], "SPILL_PERSISTENT_QUEUE")
        self.assertEqual(bp.evaluate(1500, 1000, False)["action"], "DROP_OLDEST_BATCH")

    def test_070_memory_backpressure_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            CollectorMemoryBackpressureGovernor(limit_mib=1000, spike_limit_mib=1200)
        bp = CollectorMemoryBackpressureGovernor()
        with self.assertRaises(ValueError):
            bp.evaluate(-1, 0)


class TestFinOpsPIIAndSLOBurn(unittest.TestCase):
    def test_071_luhn_validator(self) -> None:
        self.assertTrue(_luhn_valid("4532015112830366"))
        self.assertFalse(_luhn_valid("4532015112830367"))
        self.assertFalse(_luhn_valid("12345"))

    def test_072_pii_redactor_scrubs_all_classes(self) -> None:
        red = TelemetryPIIRedactor("otel-hmac-secret-2027", max_attribute_length=512)
        s = "email=alice@corp.io ssn=123-45-6789 card=4532-0151-1283-0366 auth=Bearer secretTok99 key=AKIAIOSFODNN7EXAMPLE"
        cleaned, hits = red.scrub_string(s)
        self.assertNotIn("alice@corp.io", cleaned)
        self.assertNotIn("123-45-6789", cleaned)
        self.assertNotIn("4532-0151-1283-0366", cleaned)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", cleaned)
        for tag in ("EMAIL", "SSN", "PAN", "BEARER", "API_KEY"):
            self.assertIn(tag, hits)

    def test_073_pii_redactor_jwt_and_truncation(self) -> None:
        red = TelemetryPIIRedactor("otel-hmac-secret-2027", max_attribute_length=40)
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        cleaned, hits = red.scrub_string(f"tok={jwt} " + "A" * 60)
        self.assertIn("JWT", hits)
        self.assertIn("TRUNCATED", hits)

    def test_074_pii_pseudonymize_deterministic(self) -> None:
        red = TelemetryPIIRedactor("otel-hmac-secret-2027")
        p1 = red.pseudonymize("user-42")
        p2 = red.pseudonymize("user-42")
        p3 = red.pseudonymize("user-43")
        self.assertEqual(p1, p2)
        self.assertNotEqual(p1, p3)
        self.assertTrue(p1.startswith("pseudo_"))

    def test_075_pii_attribute_overflow_cap(self) -> None:
        red = TelemetryPIIRedactor("otel-hmac-secret-2027", max_attributes=5)
        res = red.scrub_attributes({f"k{i}": f"v{i}" for i in range(9)}, pseudonymize_keys={"k0"})
        self.assertEqual(len(res["attributes"]), 5)
        self.assertEqual(res["dropped_overflow_attrs"], 4)
        self.assertIn("PSEUDONYMIZED", res["redactions"])

    def test_076_finops_tail_sampling_savings(self) -> None:
        calc = ObservabilityFinOpsCalculator(monthly_usd_cap=20000.0)
        res = calc.estimate_monthly_spend(raw_trace_gb_per_day=200.0, tail_keep_ratio=0.10, raw_log_gb_per_day=100.0, active_metric_series=200000)
        self.assertEqual(res["breaker_state"], "NORMAL")
        self.assertGreater(res["tail_sampling_savings_usd"], 8000.0)

    def test_077_finops_soft_and_hard_breaker(self) -> None:
        calc = ObservabilityFinOpsCalculator(monthly_usd_cap=5000.0)
        soft = calc.estimate_monthly_spend(raw_trace_gb_per_day=100.0, tail_keep_ratio=0.50, raw_log_gb_per_day=45.0, active_metric_series=10000)
        hard = calc.estimate_monthly_spend(raw_trace_gb_per_day=300.0, tail_keep_ratio=0.80, raw_log_gb_per_day=200.0, active_metric_series=500000)
        self.assertEqual(soft["breaker_state"], "SOFT_ALERT_DOWNGRADE")
        self.assertEqual(hard["breaker_state"], "HARD_CAP_SHED")

    def test_078_finops_penny_exact_showback(self) -> None:
        alloc = ObservabilityFinOpsCalculator.allocate_showback_penny_exact(100.00, {"a": 1, "b": 1, "c": 1})
        self.assertEqual(round(sum(alloc.values()), 2), 100.00)
        self.assertEqual(alloc["a"], 33.34)
        self.assertEqual(alloc["b"], 33.33)
        self.assertEqual(alloc["c"], 33.33)

    def test_079_slo_burn_rate_reconstruction_and_alerts(self) -> None:
        slo = SLOBurnRateEngine(slo_target=0.999)
        err_rate = slo.reconstruct_error_rate(error_traces=20, sampled_ok_traces=99, baseline_sample_rate=0.10)
        self.assertAlmostEqual(err_rate, 20.0 / 1010.0, places=5)
        self.assertEqual(slo.evaluate_burn(0.02, 0.015)["alert"], "PAGE_CRITICAL_FAST_BURN")
        self.assertEqual(slo.evaluate_burn(0.008, 0.007)["alert"], "PAGE_HIGH_SLOW_BURN")
        self.assertEqual(slo.evaluate_burn(0.004, 0.0035)["alert"], "TICKET_WARNING")
        self.assertEqual(slo.evaluate_burn(0.0005, 0.0005)["alert"], "OK")

    def test_080_audit_chain_append_verify_tamper(self) -> None:
        ch = TelemetryAuditChain("audit-secret-2027")
        ch.append("TAIL_POLICY_UPDATE", "sre-bot", {"baseline_rate": 0.05}, 1700000001)
        ch.append("CARDINALITY_DROP", "collector-01", {"metric": "req_total", "label": "user_id"}, 1700000002)
        self.assertTrue(ch.verify()["valid"])
        ch.entries[0]["payload"]["baseline_rate"] = 0.50
        v = ch.verify()
        self.assertFalse(v["valid"])
        self.assertEqual(v["broken_seq"], 1)


def _register_parametric_tests() -> None:
    # 81..130: 50 boundary tests across OTL001-OTL018 numeric & boolean configs
    rule_cases = [
        ("081_lim_512_ok", {"limit_mib: 4096": "limit_mib: 512", "spike_limit_mib: 1024": "spike_limit_mib: 128"}, None),
        ("082_lim_equal_spike_bad", {"limit_mib: 4096": "limit_mib: 1024", "spike_limit_mib: 1024": "spike_limit_mib: 1024"}, "OTL002"),
        ("083_batch_255_bad", {"send_batch_size: 4096": "send_batch_size: 255"}, "OTL004"),
        ("084_batch_256_ok", {"send_batch_size: 4096": "send_batch_size: 256"}, None),
        ("085_batch_65536_ok", {"send_batch_size: 4096": "send_batch_size: 65536"}, None),
        ("086_batch_65537_bad", {"send_batch_size: 4096": "send_batch_size: 65537"}, "OTL004"),
        ("087_batch_to_30_ok", {"batch_timeout_seconds: 5": "batch_timeout_seconds: 30"}, None),
        ("088_batch_to_31_bad", {"batch_timeout_seconds: 5": "batch_timeout_seconds: 31"}, "OTL004"),
        ("089_dw_2_ok", {"decision_wait_seconds: 10": "decision_wait_seconds: 2"}, None),
        ("090_dw_60_ok", {"decision_wait_seconds: 10": "decision_wait_seconds: 60"}, None),
        ("091_dw_61_bad", {"decision_wait_seconds: 10": "decision_wait_seconds: 61"}, "OTL006"),
        ("092_nt_1000_ok", {"num_traces: 100000": "num_traces: 1000"}, None),
        ("093_nt_500000_ok", {"num_traces: 100000": "num_traces: 500000"}, None),
        ("094_nt_500001_bad", {"num_traces: 100000": "num_traces: 500001"}, "OTL006"),
        ("095_nt_999_bad", {"num_traces: 100000": "num_traces: 999"}, "OTL006"),
        ("096_card_100_ok", {"metric_cardinality_limit: 5000": "metric_cardinality_limit: 100"}, None),
        ("097_card_50000_ok", {"metric_cardinality_limit: 5000": "metric_cardinality_limit: 50000"}, None),
        ("098_card_50001_bad", {"metric_cardinality_limit: 5000": "metric_cardinality_limit: 50001"}, "OTL009"),
        ("099_card_99_bad", {"metric_cardinality_limit: 5000": "metric_cardinality_limit: 99"}, "OTL009"),
        ("100_q_100_ok", {"queue_size: 10000": "queue_size: 100"}, None),
        ("101_q_100000_ok", {"queue_size: 10000": "queue_size: 100000"}, None),
        ("102_q_100001_bad", {"queue_size: 10000": "queue_size: 100001"}, "OTL011"),
        ("103_q_99_bad", {"queue_size: 10000": "queue_size: 99"}, "OTL011"),
        ("104_attr_64_ok", {"max_attribute_length: 1024": "max_attribute_length: 64"}, None),
        ("105_attr_4096_ok", {"max_attribute_length: 1024": "max_attribute_length: 4096"}, None),
        ("106_attr_4097_bad", {"max_attribute_length: 1024": "max_attribute_length: 4097"}, "OTL013"),
        ("107_attr_63_bad", {"max_attribute_length: 1024": "max_attribute_length: 63"}, "OTL013"),
        ("108_hot_1_ok", {"hot_retention_days: 30": "hot_retention_days: 1"}, None),
        ("109_hot_90_ok", {"hot_retention_days: 30": "hot_retention_days: 90"}, None),
        ("110_hot_91_bad", {"hot_retention_days: 30": "hot_retention_days: 91"}, "OTL018"),
        ("111_hot_0_bad", {"hot_retention_days: 30": "hot_retention_days: 0"}, "OTL018"),
        ("112_lbl_session_id_bad", {"metric_allowed_labels: [service, env, region, http_route, status_class]": "metric_allowed_labels: [service, session_id]"}, "OTL008"),
        ("113_lbl_trace_id_bad", {"metric_allowed_labels: [service, env, region, http_route, status_class]": "metric_allowed_labels: [service, trace_id]"}, "OTL008"),
        ("114_comp_snappy_ok", {"compression: zstd": "compression: snappy"}, None),
        ("115_ghp_secret_bad", {"api_key: ${env:OTEL_BACKEND_TOKEN}": "api_key: ghp_1234567890abcdefghij1234"}, "OTL001"),
        ("116_slack_secret_bad", {"api_key: ${env:OTEL_BACKEND_TOKEN}": "api_key: xoxb-1234567890-abcdef123456"}, "OTL001"),
        ("117_kms_ref_ok", {"api_key: ${env:OTEL_BACKEND_TOKEN}": "api_key: ${kms:otel_prod_key}"}, None),
        ("118_vault_ref_ok", {"api_key: ${env:OTEL_BACKEND_TOKEN}": "api_key: vault:secret/otel/token"}, None),
        ("119_finops_1usd_ok", {"otel_finops_monthly_usd_cap: 15000": "otel_finops_monthly_usd_cap: 1"}, None),
        ("120_finops_1gb_ok", {"max_ingest_gb_per_day: 500": "max_ingest_gb_per_day: 1"}, None),
    ]
    for label, rep, expected_rule in rule_cases:
        def _mk(r=rep, exp=expected_rule):
            def _t(self: unittest.TestCase) -> None:
                ids = {f.rule_id for f in audit_otel_config(_mut(r))}
                if exp is None:
                    self.assertEqual(ids, set())
                else:
                    self.assertIn(exp, ids)
            return _t
        setattr(TestOTLStaticAuditorAndSARIF, f"test_{label}", _mk())

    # 121..180: 60 ConsistentHashTraceRouter + CompositeTailSamplingEngine parametric tests
    for idx in range(1, 31):
        def _mk_route(i=idx):
            def _t(self: unittest.TestCase) -> None:
                nodes = [f"gw-{n}" for n in range(1, (i % 6) + 2)]
                router = ConsistentHashTraceRouter(nodes, vnodes=16 + (i % 16))
                tid = f"00-4bf92f3577b34da6a3ce929d0e0e{i:04x}"
                n1 = router.route_trace(tid)
                n2 = router.route_trace(tid)
                self.assertEqual(n1, n2)
                self.assertIn(n1, nodes)
            return _t
        setattr(TestTailSamplingAndCardinality, f"test_{120 + idx:03d}_consistent_route_{idx:02d}", _mk_route())

    for idx in range(1, 31):
        def _mk_ts(i=idx):
            def _t(self: unittest.TestCase) -> None:
                thresh = 100.0 + i * 25.0
                eng = CompositeTailSamplingEngine(latency_threshold_ms=thresh, baseline_sample_rate=0.0)
                fast = eng.evaluate_trace(f"fast-{i}", [TraceSpan(f"fast-{i}", "s1", "api", thresh - 1.0)])
                slow = eng.evaluate_trace(f"slow-{i}", [TraceSpan(f"slow-{i}", "s1", "api", thresh)])
                self.assertFalse(fast["sampled"])
                self.assertTrue(slow["sampled"] and slow["policy"] == "LATENCY_SLOW_100PCT")
            return _t
        setattr(TestTailSamplingAndCardinality, f"test_{150 + idx:03d}_tail_latency_edge_{idx:02d}", _mk_ts())

    # 181..230: 50 Cardinality + Memory Backpressure parametric tests
    for idx in range(1, 26):
        def _mk_card(i=idx):
            def _t(self: unittest.TestCase) -> None:
                cap = i + 2
                gov = MetricCardinalityGovernor(max_series_per_metric=cap)
                for j in range(cap):
                    r = gov.record_metric(f"m_{i}", {"env": "prod", "code": str(j)})
                    self.assertFalse(r["overflow"])
                ov = gov.record_metric(f"m_{i}", {"env": "prod", "code": "overflow_val"})
                self.assertTrue(ov["overflow"])
                self.assertEqual(ov["active_series"], cap)
            return _t
        setattr(TestTailSamplingAndCardinality, f"test_{180 + idx:03d}_cardinality_cap_{idx:02d}", _mk_card())

    for idx in range(1, 26):
        def _mk_bp(i=idx):
            def _t(self: unittest.TestCase) -> None:
                lim = 1000 + i * 200
                spike = 250 + i * 20
                bp = CollectorMemoryBackpressureGovernor(limit_mib=lim, spike_limit_mib=spike, queue_capacity=500)
                self.assertEqual(bp.evaluate(lim - spike - 1, 10)["action"], "ALLOW")
                self.assertEqual(bp.evaluate(lim - spike, 10)["action"], "SOFT_THROTTLE")
                self.assertEqual(bp.evaluate(lim, 10)["action"], "HARD_REFUSE_429")
            return _t
        setattr(TestTailSamplingAndCardinality, f"test_{205 + idx:03d}_backpressure_bounds_{idx:02d}", _mk_bp())

    # 231..310: 80 FinOps Showback, PII, SLO Burn & Audit Chain parametric tests
    for idx in range(1, 26):
        def _mk_show(i=idx):
            def _t(self: unittest.TestCase) -> None:
                total = round(137.19 * i + 0.01 * (i % 7), 2)
                weights = {"core": 1.0 + i * 0.3, "edge": 2.0 + (i % 5), "ml": 0.7 + (i % 3) * 0.4, "data": 1.5}
                alloc = ObservabilityFinOpsCalculator.allocate_showback_penny_exact(total, weights)
                self.assertEqual(round(sum(alloc.values()), 2), total)
            return _t
        setattr(TestFinOpsPIIAndSLOBurn, f"test_{230 + idx:03d}_penny_exact_showback_{idx:02d}", _mk_show())

    for idx in range(1, 26):
        def _mk_pii(i=idx):
            def _t(self: unittest.TestCase) -> None:
                red = TelemetryPIIRedactor(f"secret-key-2027-{i:02d}", max_attribute_length=256)
                raw = f"user_{i}@tenant{i}.example.com ssn=123-45-{1000 + i:04d}"
                out, hits = red.scrub_string(raw)
                self.assertNotIn(f"user_{i}@tenant{i}.example.com", out)
                self.assertIn("EMAIL", hits)
                self.assertIn("SSN", hits)
            return _t
        setattr(TestFinOpsPIIAndSLOBurn, f"test_{255 + idx:03d}_pii_scrub_case_{idx:02d}", _mk_pii())

    for idx in range(1, 16):
        def _mk_slo(i=idx):
            def _t(self: unittest.TestCase) -> None:
                slo = SLOBurnRateEngine(slo_target=0.999)
                rate = 0.05 + 0.05 * i
                if rate > 1.0:
                    rate = 1.0
                err = slo.reconstruct_error_rate(error_traces=i, sampled_ok_traces=100, baseline_sample_rate=rate)
                expected = i / (i + 100.0 / rate)
                self.assertAlmostEqual(err, expected, places=8)
            return _t
        setattr(TestFinOpsPIIAndSLOBurn, f"test_{280 + idx:03d}_slo_weight_recon_{idx:02d}", _mk_slo())

    for idx in range(1, 16):
        def _mk_chain(i=idx):
            def _t(self: unittest.TestCase) -> None:
                ch = TelemetryAuditChain(f"chain-key-2027-{i:02d}")
                for step in range(1, (i % 5) + 3):
                    ch.append("FINOPS_EVENT", f"gw-{i}", {"step": step, "usd": i * step}, 1700000000 + step)
                self.assertTrue(ch.verify()["valid"])
                self.assertEqual(ch.verify()["length"], (i % 5) + 2)
            return _t
        setattr(TestFinOpsPIIAndSLOBurn, f"test_{295 + idx:03d}_audit_chain_seq_{idx:02d}", _mk_chain())


_register_parametric_tests()


if __name__ == "__main__":
    unittest.main()
