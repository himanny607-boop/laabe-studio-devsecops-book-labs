#!/usr/bin/env python3
"""
test_promql_schema_suite.py — 70-Test Zero-Dependency Verification Suite for Book110 (Milestone #110).
Run with: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_promql_schema_suite.py
"""
from __future__ import annotations

import unittest

from json_schema_2020_12_gate import (
    DRAFT_2020_12_URI,
    JSONSchema202012Gate,
    JSONSchema202012Validator,
    export_schema_sarif,
    resolve_json_pointer,
)
from promql_cardinality_auditor import (
    PromQLCardinalityAuditor,
    compute_slo_error_budget,
    estimate_metric_cardinality,
    export_prom_sarif,
    generate_mwmb_alert_expr,
    parse_prom_duration_seconds,
)
from reliability_contract_gate import UnifiedReliabilityContractGate


def make_clean_prom_bundle() -> dict:
    return {
        "service_name": "checkout-api",
        "scrape_interval_seconds": 15.0,
        "max_series_budget": 20_000,
        "metrics": [
            {
                "name": "checkout_http_requests_total",
                "type": "counter",
                "labels": {"method": 4, "route": 12, "status_class": 5},
            },
            {
                "name": "checkout_http_request_duration_seconds",
                "type": "histogram",
                "buckets": 10,
                "labels": {"route": 12, "method": 4},
            },
        ],
        "recording_rules": [
            {
                "record": "service:checkout_http_requests:rate5m",
                "expr": 'sum by (route, status_class) (rate(checkout_http_requests_total{job="checkout-api"}[5m]))',
            },
            {
                "record": "service:checkout_http_duration_bucket:rate5m",
                "expr": 'sum by (le, route) (rate(checkout_http_request_duration_seconds_bucket{job="checkout-api"}[5m]))',
            },
        ],
        "alert_rules": [
            {
                "alert": "CheckoutSLOBurnRateFast",
                "is_slo_burn_rate": True,
                "expr": generate_mwmb_alert_expr("service:checkout_http_errors:ratio_rate", 0.999, 14.4, "1h", "5m"),
                "labels": {"severity": "critical"},
                "annotations": {"runbook_url": "https://runbooks.example.com/checkout-slo"},
            },
            {
                "alert": "CheckoutHighP99Latency",
                "for": "5m",
                "expr": 'histogram_quantile(0.99, sum by (le, route) (rate(checkout_http_request_duration_seconds_bucket{job="checkout-api"}[5m]))) > 0.25',
                "labels": {"severity": "warning"},
                "annotations": {"summary": "p99 > 250ms"},
            },
        ],
        "queries": [
            'histogram_quantile(0.95, sum by (le) (rate(checkout_http_request_duration_seconds_bucket{job="checkout-api"}[5m])))',
        ],
    }


def make_clean_schema_v1() -> dict:
    return {
        "$schema": DRAFT_2020_12_URI,
        "$id": "https://schemas.example.com/events/order-created.v1.json",
        "type": "object",
        "$defs": {
            "money": {
                "type": "object",
                "properties": {
                    "currency": {"type": "string", "enum": ["USD", "EUR", "GBP"]},
                    "cents": {"type": "integer", "minimum": 0, "maximum": 100_000_000},
                },
                "required": ["currency", "cents"],
                "unevaluatedProperties": False,
            },
            "baseEvent": {
                "type": "object",
                "properties": {
                    "event_id": {"type": "string", "minLength": 8, "maxLength": 64},
                    "version": {"type": "integer", "const": 1},
                },
                "required": ["event_id", "version"],
            },
        },
        "allOf": [{"$ref": "#/$defs/baseEvent"}],
        "properties": {
            "amount": {"$ref": "#/$defs/money"},
            "tags": {"type": "array", "prefixItems": [{"type": "string"}], "items": {"type": "string"}, "maxItems": 10},
        },
        "required": ["amount"],
        "unevaluatedProperties": False,
    }


class TestPromQLHelpersAndMath(unittest.TestCase):
    def test_01_duration_parsing(self) -> None:
        self.assertEqual(parse_prom_duration_seconds("500ms"), 0.5)
        self.assertEqual(parse_prom_duration_seconds("15s"), 15.0)
        self.assertEqual(parse_prom_duration_seconds("5m"), 300.0)
        self.assertEqual(parse_prom_duration_seconds("1h"), 3600.0)
        self.assertIsNone(parse_prom_duration_seconds("invalid"))

    def test_02_slo_error_budget_three_nines_14_4x(self) -> None:
        res = compute_slo_error_budget(0.999, window_days=30.0, burn_rate=14.4)
        self.assertAlmostEqual(res["error_budget_ratio"], 0.001, places=6)
        self.assertAlmostEqual(res["exhaustion_hours"], 50.0, places=2)
        self.assertAlmostEqual(res["allowed_downtime_minutes"], 43.2, places=2)
        self.assertAlmostEqual(res["error_rate_threshold"], 0.0144, places=6)

    def test_03_slo_error_budget_four_nines(self) -> None:
        res = compute_slo_error_budget(0.9999, window_days=30.0, burn_rate=6.0)
        self.assertAlmostEqual(res["allowed_downtime_minutes"], 4.32, places=2)
        self.assertAlmostEqual(res["exhaustion_hours"], 120.0, places=2)

    def test_04_slo_rejects_invalid_target(self) -> None:
        with self.assertRaises(ValueError):
            compute_slo_error_budget(1.0)
        with self.assertRaises(ValueError):
            compute_slo_error_budget(0.999, burn_rate=0)

    def test_05_cardinality_cartesian_product(self) -> None:
        self.assertEqual(estimate_metric_cardinality({"route": 10, "method": 4, "status": 5}, bucket_count=12), 2400)

    def test_06_mwmb_expression_contains_and_guard(self) -> None:
        expr = generate_mwmb_alert_expr("svc:errors:ratio_rate", 0.999, 14.4, "1h", "5m")
        self.assertIn(" and ", expr)
        self.assertIn("14.4 * 0.001", expr)


class TestPromQLCardinalityAuditor(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = PromQLCardinalityAuditor()

    def test_07_clean_prometheus_bundle_passes_100(self) -> None:
        rep = self.auditor.audit_bundle(make_clean_prom_bundle())
        self.assertTrue(rep.passed)
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.exit_code, 0)
        self.assertEqual(rep.estimated_series, 4 * 12 * 5 + 12 * 4 * 12)

    def test_08_counter_missing_total_flagged(self) -> None:
        b = make_clean_prom_bundle()
        b["metrics"][0]["name"] = "checkout_http_requests"
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-001" for f in rep.findings))

    def test_09_non_si_unit_flagged(self) -> None:
        b = make_clean_prom_bundle()
        b["metrics"][1]["name"] = "checkout_latency_ms"
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-001" for f in rep.findings))

    def test_10_unbounded_user_id_label_critical(self) -> None:
        b = make_clean_prom_bundle()
        b["metrics"][0]["labels"]["user_id"] = 250_000
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-002" and f.severity == "CRITICAL" for f in rep.findings))
        self.assertEqual(rep.exit_code, 2)

    def test_11_unbounded_trace_id_label_critical(self) -> None:
        b = make_clean_prom_bundle()
        b["metrics"][0]["labels"]["trace_id"] = 1_000_000
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-002" for f in rep.findings))

    def test_12_high_cardinality_single_label_over_500(self) -> None:
        b = make_clean_prom_bundle()
        b["metrics"][0]["labels"]["tenant_slug"] = 1200
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-002" and f.severity == "HIGH" for f in rep.findings))

    def test_13_excessive_histogram_buckets_flagged(self) -> None:
        b = make_clean_prom_bundle()
        b["metrics"][1]["buckets"] = 40
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-003" for f in rep.findings))

    def test_14_aggregate_series_budget_exceeded(self) -> None:
        b = make_clean_prom_bundle()
        b["max_series_budget"] = 500
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-003" and f.severity == "CRITICAL" for f in rep.findings))

    def test_15_rate_of_sum_antipattern_critical(self) -> None:
        b = make_clean_prom_bundle()
        b["queries"] = ['rate(sum(checkout_http_requests_total{job="checkout-api"})[5m])']
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-004" and f.severity == "CRITICAL" for f in rep.findings))

    def test_16_rate_window_too_short_flagged(self) -> None:
        b = make_clean_prom_bundle()
        b["queries"] = ['sum(rate(checkout_http_requests_total{job="checkout-api"}[30s]))']
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-005" for f in rep.findings))

    def test_17_histogram_quantile_missing_le_critical(self) -> None:
        b = make_clean_prom_bundle()
        b["queries"] = ['histogram_quantile(0.99, sum by (route) (rate(checkout_http_request_duration_seconds_bucket{job="checkout-api"}[5m])))']
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-006" and f.severity == "CRITICAL" for f in rep.findings))

    def test_18_histogram_quantile_missing_bucket_critical(self) -> None:
        b = make_clean_prom_bundle()
        b["queries"] = ['histogram_quantile(0.99, sum by (le) (rate(checkout_http_request_duration_seconds_sum{job="checkout-api"}[5m])))']
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-006" for f in rep.findings))

    def test_19_histogram_quantile_phi_99_instead_of_099(self) -> None:
        b = make_clean_prom_bundle()
        b["queries"] = ['histogram_quantile(99, sum by (le) (rate(checkout_http_request_duration_seconds_bucket{job="checkout-api"}[5m])))']
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-007" for f in rep.findings))

    def test_20_alert_missing_for_duration_flagged(self) -> None:
        b = make_clean_prom_bundle()
        b["alert_rules"][1]["for"] = ""
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-008" for f in rep.findings))

    def test_21_slo_alert_missing_dual_window_and_guard(self) -> None:
        b = make_clean_prom_bundle()
        b["alert_rules"][0]["expr"] = "service:checkout_http_errors:ratio_rate1h > 0.0144"
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-009" and f.severity == "HIGH" for f in rep.findings))

    def test_22_recording_rule_naming_violation(self) -> None:
        b = make_clean_prom_bundle()
        b["recording_rules"][0]["record"] = "bad_recording_name"
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-010" for f in rep.findings))

    def test_23_recording_rule_dropping_le_critical(self) -> None:
        b = make_clean_prom_bundle()
        b["recording_rules"][1]["expr"] = 'sum by (route) (rate(checkout_http_request_duration_seconds_bucket{job="checkout-api"}[5m]))'
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-011" and f.severity == "CRITICAL" for f in rep.findings))

    def test_24_critical_alert_missing_runbook_url(self) -> None:
        b = make_clean_prom_bundle()
        b["alert_rules"][0]["annotations"] = {}
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-012" for f in rep.findings))

    def test_25_wildcard_regex_matcher_full_scan_blocked(self) -> None:
        b = make_clean_prom_bundle()
        b["queries"] = ['sum(rate(checkout_http_requests_total{route=~".*"}[5m]))']
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-014" for f in rep.findings))

    def test_26_irate_in_alert_rule_blocked(self) -> None:
        b = make_clean_prom_bundle()
        b["alert_rules"][1]["expr"] = 'sum(irate(checkout_http_requests_total{job="checkout-api"}[5m])) > 100'
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-016" for f in rep.findings))

    def test_27_unbalanced_promql_delimiters_critical(self) -> None:
        b = make_clean_prom_bundle()
        b["queries"] = ['sum(rate(checkout_http_requests_total{job="checkout-api"}[5m])']
        rep = self.auditor.audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-017" and f.severity == "CRITICAL" for f in rep.findings))

    def test_28_prom_sarif_export(self) -> None:
        b = make_clean_prom_bundle()
        b["queries"] = ['rate(sum(x{job="a"})[5m])']
        sarif = export_prom_sarif(self.auditor.audit_bundle(b))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "PROM-004")


class TestJSONSchema202012Validator(unittest.TestCase):
    def test_29_json_pointer_tilde_unescaping(self) -> None:
        doc = {"$defs": {"a/b": {"c~d": 42}}}
        self.assertEqual(resolve_json_pointer(doc, "#/$defs/a~1b/c~0d"), 42)

    def test_30_valid_v1_payload_passes(self) -> None:
        v = JSONSchema202012Validator(make_clean_schema_v1())
        payload = {"event_id": "evt-2026-0001", "version": 1, "amount": {"currency": "USD", "cents": 1999}, "tags": ["vip", "web"]}
        self.assertEqual(v.validate(payload), [])

    def test_31_unevaluated_properties_sees_through_allof_and_ref(self) -> None:
        # event_id and version are defined inside $defs/baseEvent via allOf + $ref!
        # unevaluatedProperties: false MUST allow them while rejecting unknown 'rogue_key'!
        v = JSONSchema202012Validator(make_clean_schema_v1())
        payload = {
            "event_id": "evt-2026-0001",
            "version": 1,
            "amount": {"currency": "EUR", "cents": 500},
            "rogue_key": "should-fail",
        }
        errs = v.validate(payload)
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0].keyword, "unevaluatedProperties")
        self.assertEqual(errs[0].path, "$.rogue_key")

    def test_32_boolean_not_accepted_as_integer(self) -> None:
        v = JSONSchema202012Validator(make_clean_schema_v1())
        payload = {"event_id": "evt-2026-0001", "version": 1, "amount": {"currency": "USD", "cents": True}}
        errs = v.validate(payload)
        self.assertTrue(any(e.keyword == "type" for e in errs))

    def test_33_prefix_items_and_items_2020_12(self) -> None:
        schema = {
            "type": "array",
            "prefixItems": [{"type": "integer"}, {"type": "string"}],
            "items": {"type": "boolean"},
        }
        v = JSONSchema202012Validator(schema)
        self.assertEqual(v.validate([1, "ok", True, False]), [])
        self.assertTrue(len(v.validate([1, "ok", 99])) == 1)

    def test_34_unevaluated_items_false_rejects_extra_tuple_items(self) -> None:
        schema = {
            "type": "array",
            "allOf": [{"prefixItems": [{"type": "string"}, {"type": "integer"}]}],
            "unevaluatedItems": False,
        }
        v = JSONSchema202012Validator(schema)
        self.assertEqual(v.validate(["a", 1]), [])
        errs = v.validate(["a", 1, "extra"])
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0].keyword, "unevaluatedItems")

    def test_35_dynamic_ref_extensible_recursive_tree(self) -> None:
        # Classic Draft 2020-12 $dynamicAnchor / $dynamicRef extensible tree schema
        tree_schema = {
            "$schema": DRAFT_2020_12_URI,
            "$id": "https://schemas.example.com/strict-tree.json",
            "$dynamicAnchor": "node",
            "type": "object",
            "properties": {
                "data": {"type": "integer"},
                "children": {"type": "array", "items": {"$dynamicRef": "#node"}},
            },
            "required": ["data"],
            "unevaluatedProperties": False,
        }
        v = JSONSchema202012Validator(tree_schema)
        self.assertEqual(v.validate({"data": 1, "children": [{"data": 2, "children": [{"data": 3}]}]}), [])
        errs = v.validate({"data": 1, "children": [{"data": "not-an-int"}]})
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0].path, "$.children[0].data")

    def test_36_dependent_required_enforced(self) -> None:
        schema = {"type": "object", "dependentRequired": {"credit_card": ["billing_address"]}}
        v = JSONSchema202012Validator(schema)
        self.assertEqual(v.validate({"credit_card": "4111", "billing_address": "1 Main St"}), [])
        self.assertTrue(any(e.keyword == "dependentRequired" for e in v.validate({"credit_card": "4111"})))

    def test_37_if_then_else_annotation_propagation(self) -> None:
        schema = {
            "type": "object",
            "properties": {"kind": {"type": "string"}},
            "if": {"properties": {"kind": {"const": "card"}}},
            "then": {"properties": {"last4": {"type": "string", "minLength": 4, "maxLength": 4}}, "required": ["last4"]},
            "else": {"properties": {"iban": {"type": "string"}}, "required": ["iban"]},
            "unevaluatedProperties": False,
        }
        v = JSONSchema202012Validator(schema)
        self.assertEqual(v.validate({"kind": "card", "last4": "4242"}), [])
        self.assertEqual(v.validate({"kind": "wire", "iban": "DE89370400440532013000"}), [])
        self.assertTrue(len(v.validate({"kind": "card", "iban": "WRONG"})) >= 1)

    def test_38_one_of_exclusivity(self) -> None:
        schema = {"oneOf": [{"multipleOf": 3}, {"multipleOf": 5}]}
        v = JSONSchema202012Validator(schema)
        self.assertEqual(v.validate(9), [])
        self.assertEqual(v.validate(10), [])
        self.assertTrue(any(e.keyword == "oneOf" for e in v.validate(15)))

    def test_39_any_of_union(self) -> None:
        schema = {"anyOf": [{"type": "string"}, {"type": "integer"}]}
        v = JSONSchema202012Validator(schema)
        self.assertEqual(v.validate("ok"), [])
        self.assertEqual(v.validate(7), [])
        self.assertTrue(any(e.keyword == "anyOf" for e in v.validate(True)))

    def test_40_not_assertion(self) -> None:
        schema = {"not": {"type": "null"}}
        v = JSONSchema202012Validator(schema)
        self.assertEqual(v.validate("non-null"), [])
        self.assertTrue(any(e.keyword == "not" for e in v.validate(None)))

    def test_41_unique_items_and_bounds(self) -> None:
        schema = {"type": "array", "uniqueItems": True, "minItems": 2, "maxItems": 4}
        v = JSONSchema202012Validator(schema)
        self.assertEqual(v.validate([1, 2, 3]), [])
        self.assertTrue(any(e.keyword == "uniqueItems" for e in v.validate([1, 1])))
        self.assertTrue(any(e.keyword == "minItems" for e in v.validate([1])))
        self.assertTrue(any(e.keyword == "maxItems" for e in v.validate([1, 2, 3, 4, 5])))

    def test_42_exclusive_bounds_and_pattern(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "rate": {"type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 1},
                "code": {"type": "string", "pattern": "^[A-Z]{3}$"},
            },
        }
        v = JSONSchema202012Validator(schema)
        self.assertEqual(v.validate({"rate": 0.5, "code": "USD"}), [])
        self.assertTrue(any(e.keyword == "exclusiveMinimum" for e in v.validate({"rate": 0})))
        self.assertTrue(any(e.keyword == "pattern" for e in v.validate({"code": "us1"})))


class TestSchemaHygieneAndBackwardCompatibility(unittest.TestCase):
    def setUp(self) -> None:
        self.gate = JSONSchema202012Gate()

    def test_43_clean_2020_12_schema_passes_100(self) -> None:
        rep = self.gate.audit_schema_hygiene(make_clean_schema_v1())
        self.assertTrue(rep.passed)
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.exit_code, 0)

    def test_44_draft07_schema_uri_flagged(self) -> None:
        s = make_clean_schema_v1()
        s["$schema"] = "http://json-schema.org/draft-07/schema#"
        rep = self.gate.audit_schema_hygiene(s)
        self.assertTrue(any(f.rule_id == "JSCH-001" for f in rep.findings))

    def test_45_missing_id_flagged(self) -> None:
        s = make_clean_schema_v1()
        del s["$id"]
        rep = self.gate.audit_schema_hygiene(s)
        self.assertTrue(any(f.rule_id == "JSCH-002" for f in rep.findings))

    def test_46_legacy_definitions_flagged(self) -> None:
        s = make_clean_schema_v1()
        s["definitions"] = {}
        rep = self.gate.audit_schema_hygiene(s)
        self.assertTrue(any(f.rule_id == "JSCH-003" for f in rep.findings))

    def test_47_legacy_tuple_items_flagged(self) -> None:
        s = make_clean_schema_v1()
        s["properties"]["legacy_tuple"] = {"type": "array", "items": [{"type": "string"}], "additionalItems": False}
        rep = self.gate.audit_schema_hygiene(s)
        self.assertTrue(any(f.rule_id == "JSCH-004" for f in rep.findings))

    def test_48_legacy_dependencies_flagged(self) -> None:
        s = make_clean_schema_v1()
        s["dependencies"] = {"a": ["b"]}
        rep = self.gate.audit_schema_hygiene(s)
        self.assertTrue(any(f.rule_id == "JSCH-005" for f in rep.findings))

    def test_49_additional_properties_false_with_allof_flagged(self) -> None:
        s = make_clean_schema_v1()
        del s["unevaluatedProperties"]
        s["additionalProperties"] = False
        rep = self.gate.audit_schema_hygiene(s)
        self.assertTrue(any(f.rule_id == "JSCH-006" and f.severity == "HIGH" for f in rep.findings))

    def test_50_safe_additive_evolution_passes(self) -> None:
        old = {
            "type": "object",
            "properties": {
                "currency": {"type": "string", "enum": ["USD", "EUR"]},
                "cents": {"type": "integer", "minimum": 0, "maximum": 10000},
            },
            "required": ["currency"],
            "unevaluatedProperties": False,
        }
        new = {
            "type": "object",
            "properties": {
                "currency": {"type": "string", "enum": ["USD", "EUR", "GBP"]},
                "cents": {"type": "integer", "minimum": 0, "maximum": 50000},
                "note": {"type": "string", "maxLength": 200},
            },
            "required": ["currency"],
            "unevaluatedProperties": False,
        }
        rep = self.gate.check_backward_compatibility(old, new)
        self.assertTrue(rep.passed)
        self.assertEqual(rep.exit_code, 0)

    def test_51_breaking_new_required_field_blocked(self) -> None:
        old = {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}
        new = {"type": "object", "properties": {"id": {"type": "string"}, "org": {"type": "string"}}, "required": ["id", "org"]}
        rep = self.gate.check_backward_compatibility(old, new)
        self.assertTrue(any(f.rule_id == "JSCH-011" and f.severity == "CRITICAL" for f in rep.findings))
        self.assertEqual(rep.exit_code, 2)

    def test_52_breaking_type_narrowing_blocked(self) -> None:
        old = {"type": ["string", "integer"]}
        new = {"type": "string"}
        rep = self.gate.check_backward_compatibility(old, new)
        self.assertTrue(any(f.rule_id == "JSCH-010" and f.severity == "CRITICAL" for f in rep.findings))

    def test_53_breaking_enum_removal_blocked(self) -> None:
        old = {"type": "string", "enum": ["USD", "EUR", "JPY"]}
        new = {"type": "string", "enum": ["USD", "EUR"]}
        rep = self.gate.check_backward_compatibility(old, new)
        self.assertTrue(any(f.rule_id == "JSCH-012" for f in rep.findings))

    def test_54_breaking_minimum_increased_blocked(self) -> None:
        old = {"type": "integer", "minimum": 1}
        new = {"type": "integer", "minimum": 10}
        rep = self.gate.check_backward_compatibility(old, new)
        self.assertTrue(any(f.rule_id == "JSCH-013" for f in rep.findings))

    def test_55_breaking_max_length_shrunk_blocked(self) -> None:
        old = {"type": "string", "maxLength": 100}
        new = {"type": "string", "maxLength": 50}
        rep = self.gate.check_backward_compatibility(old, new)
        self.assertTrue(any(f.rule_id == "JSCH-013" for f in rep.findings))

    def test_56_breaking_pattern_added_blocked(self) -> None:
        old = {"type": "string"}
        new = {"type": "string", "pattern": "^[A-Z]+$"}
        rep = self.gate.check_backward_compatibility(old, new)
        self.assertTrue(any(f.rule_id == "JSCH-014" for f in rep.findings))

    def test_57_breaking_closing_open_object_blocked(self) -> None:
        old = {"type": "object", "properties": {"a": {"type": "string"}}}
        new = {"type": "object", "properties": {"a": {"type": "string"}}, "unevaluatedProperties": False}
        rep = self.gate.check_backward_compatibility(old, new)
        self.assertTrue(any(f.rule_id == "JSCH-015" for f in rep.findings))

    def test_58_breaking_property_deletion_under_closed_schema(self) -> None:
        old = {"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "integer"}}, "unevaluatedProperties": False}
        new = {"type": "object", "properties": {"a": {"type": "string"}}, "unevaluatedProperties": False}
        rep = self.gate.check_backward_compatibility(old, new)
        self.assertTrue(any(f.rule_id == "JSCH-016" and f.severity == "CRITICAL" for f in rep.findings))

    def test_59_nested_property_breaking_change_detected(self) -> None:
        old = {"type": "object", "properties": {"meta": {"type": "object", "properties": {"env": {"type": "string", "enum": ["prod", "stage"]}}}}}
        new = {"type": "object", "properties": {"meta": {"type": "object", "properties": {"env": {"type": "string", "enum": ["prod"]}}}}}
        rep = self.gate.check_backward_compatibility(old, new)
        self.assertTrue(any(f.rule_id == "JSCH-012" and f.location == "$.meta.env" for f in rep.findings))

    def test_60_schema_sarif_export(self) -> None:
        rep = self.gate.check_backward_compatibility({"type": "string"}, {"type": "integer"})
        sarif = export_schema_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "JSCH-010")


class TestUnifiedReliabilityContractGate(unittest.TestCase):
    def setUp(self) -> None:
        self.gate = UnifiedReliabilityContractGate()

    def test_61_full_clean_release_passes_100(self) -> None:
        s1 = make_clean_schema_v1()
        sample = {"event_id": "evt-99990001", "version": 1, "amount": {"currency": "USD", "cents": 4500}, "tags": ["a"]}
        rep = self.gate.evaluate(
            service_name="checkout-api",
            prometheus_bundle=make_clean_prom_bundle(),
            new_schema=s1,
            old_schema=s1,
            sample_payloads=[sample],
        )
        self.assertTrue(rep.passed)
        self.assertEqual(rep.overall_score, 100)
        self.assertEqual(rep.exit_code, 0)

    def test_62_invalid_sample_payload_fails_gate(self) -> None:
        s1 = make_clean_schema_v1()
        bad_sample = {"event_id": "evt-99990001", "version": 1, "amount": {"currency": "BTC", "cents": 10}}
        rep = self.gate.evaluate(service_name="checkout-api", new_schema=s1, sample_payloads=[bad_sample])
        self.assertFalse(rep.passed)
        self.assertEqual(rep.exit_code, 2)
        self.assertEqual(len(rep.instance_violations), 1)

    def test_63_cardinality_explosion_blocks_clean_schema(self) -> None:
        prom = make_clean_prom_bundle()
        prom["metrics"][0]["labels"]["email"] = 500_000
        rep = self.gate.evaluate(service_name="checkout-api", prometheus_bundle=prom, new_schema=make_clean_schema_v1())
        self.assertFalse(rep.passed)
        self.assertEqual(rep.exit_code, 2)

    def test_64_breaking_schema_evolution_blocks_clean_prometheus(self) -> None:
        s1 = make_clean_schema_v1()
        s2 = make_clean_schema_v1()
        s2["required"] = ["amount", "customer_tax_id"]
        rep = self.gate.evaluate(service_name="checkout-api", prometheus_bundle=make_clean_prom_bundle(), old_schema=s1, new_schema=s2)
        self.assertFalse(rep.passed)
        self.assertEqual(rep.exit_code, 2)

    def test_65_merged_sarif_contains_all_three_runs(self) -> None:
        s1 = make_clean_schema_v1()
        rep = self.gate.evaluate(service_name="checkout-api", prometheus_bundle=make_clean_prom_bundle(), old_schema=s1, new_schema=s1)
        sarif = rep.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 3)

    def test_66_boolean_false_schema_rejects_any_instance(self) -> None:
        v = JSONSchema202012Validator(False)  # type: ignore[arg-type]
        self.assertEqual(len(v.validate({"anything": 1})), 1)

    def test_67_boolean_true_schema_accepts_any_instance(self) -> None:
        v = JSONSchema202012Validator(True)  # type: ignore[arg-type]
        self.assertEqual(v.validate({"anything": 1}), [])

    def test_68_pattern_properties_evaluated_before_unevaluated(self) -> None:
        schema = {
            "type": "object",
            "patternProperties": {"^x-": {"type": "string"}},
            "unevaluatedProperties": False,
        }
        v = JSONSchema202012Validator(schema)
        self.assertEqual(v.validate({"x-trace": "abc"}), [])
        self.assertEqual(len(v.validate({"y-other": "abc"})), 1)

    def test_69_empty_promql_rejected(self) -> None:
        b = make_clean_prom_bundle()
        b["queries"] = ["   "]
        rep = PromQLCardinalityAuditor().audit_bundle(b)
        self.assertTrue(any(f.rule_id == "PROM-013" for f in rep.findings))

    def test_70_unresolved_ref_produces_violation(self) -> None:
        v = JSONSchema202012Validator({"$ref": "#/$defs/doesNotExist"})
        errs = v.validate({})
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0].keyword, "$ref")


if __name__ == "__main__":
    unittest.main()
