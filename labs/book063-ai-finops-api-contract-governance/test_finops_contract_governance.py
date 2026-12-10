"""Comprehensive zero-dependency unit test suite for Book63.

Covers api_contract_guard.py and ai_finops_engine.py across 46 test cases:
- OpenAPI 3.x / JSON Schema request contravariance & response covariance
- Local $ref pointer resolution & cycle protection
- Deprecation sunset lifecycle enforcement & RFC 8594 header audits
- Waiver ledger matching, expiry, governance scoring, and RFC 7807 / Markdown / JSON
- Exact Decimal (ROUND_HALF_EVEN, 8-decimal) token cost attribution & zero float drift
- Largest-remainder shared overhead allocation
- Prompt-cache ROI breakeven & unprofitable cold-write detection
- 36-month Cloud API vs. Local Ollama TCO crossover & throughput saturation
- EWMA + Z-Score SpendCircuitBreaker CLOSED/OPEN/HALF_OPEN state transitions
- Durable SQLite WAL cost ledger persistence, idempotency, CSV & JSONL exports
"""

from __future__ import annotations

from datetime import date
from decimal import Decimal
import json
from pathlib import Path
import tempfile
import unittest

from api_contract_guard import (
    BreakingChangeSeverity,
    DeprecationPolicy,
    GateDecision,
    GatePolicy,
    OpenAPIContractAuditor,
    SchemaCompatibilityEngine,
    SchemaPosition,
    WaiverRecord,
    canonical_fingerprint,
    resolve_json_pointer,
)
from ai_finops_engine import (
    BreakerState,
    CacheScenario,
    CircuitBreakerConfig,
    CloudVsLocalTCOSimulator,
    DecimalCostCalculator,
    FallbackAction,
    LocalHardwareProfile,
    ModelPricing,
    PromptCacheROICalculator,
    SQLiteCostLedger,
    SpendCircuitBreaker,
    TokenUsageEvent,
    WorkloadProfile,
    default_pricing_catalog,
    quantize_cents,
    quantize_usd,
)


def _sample_base_spec() -> dict:
    """Build a representative OpenAPI 3.1 contract for test scenarios."""
    return {
        "openapi": "3.1.0",
        "info": {"title": "Billing Ledger API", "version": "1.0.0"},
        "components": {
            "schemas": {
                "InvoiceCreate": {
                    "type": "object",
                    "required": ["org_billing_id", "amount_cents"],
                    "properties": {
                        "org_billing_id": {"type": "string", "format": "uuid"},
                        "amount_cents": {"type": "integer", "minimum": 1},
                        "currency": {
                            "type": "string",
                            "enum": ["USD", "EUR"],
                        },
                        "memo": {"type": "string", "maxLength": 200},
                    },
                },
                "InvoiceResponse": {
                    "type": "object",
                    "required": ["invoice_id", "status", "total_cents"],
                    "properties": {
                        "invoice_id": {"type": "string", "format": "uuid"},
                        "status": {
                            "type": "string",
                            "enum": ["DRAFT", "OPEN", "PAID"],
                        },
                        "total_cents": {"type": "integer"},
                        "notes": {"type": ["string", "null"]},
                    },
                },
            }
        },
        "paths": {
            "/v1/invoices": {
                "post": {
                    "operationId": "createInvoice",
                    "parameters": [
                        {
                            "name": "X-Caller-Scope",
                            "in": "header",
                            "required": False,
                            "schema": {"type": "string"},
                        }
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/InvoiceCreate"}
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "headers": {
                                "X-Request-Id": {
                                    "required": True,
                                    "schema": {"type": "string"},
                                }
                            },
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/InvoiceResponse"}
                                }
                            },
                        }
                    },
                }
            },
            "/v1/legacy-export": {
                "get": {
                    "operationId": "legacyExport",
                    "deprecated": True,
                    "x-sunset": "2026-06-01",
                    "responses": {
                        "200": {
                            "description": "OK",
                            "headers": {
                                "Sunset": {"required": True, "schema": {"type": "string"}}
                            },
                        }
                    },
                }
            },
        },
    }


def _clone(obj: dict) -> dict:
    return json.loads(json.dumps(obj))


class TestSchemaCompatibilityEngine(unittest.TestCase):
    """Tests 01-14: JSON Schema contravariance/covariance and $ref resolution."""

    def test_01_request_type_widening_integer_to_number_is_non_breaking(self) -> None:
        engine = SchemaCompatibilityEngine()
        findings = engine.diff_schemas(
            {"type": "integer"},
            {"type": "number"},
            SchemaPosition.REQUEST,
            "req.amount",
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, BreakingChangeSeverity.NON_BREAKING)
        self.assertEqual(findings[0].rule_id, "SCH001")

    def test_02_response_type_widening_integer_to_number_is_breaking(self) -> None:
        engine = SchemaCompatibilityEngine()
        findings = engine.diff_schemas(
            {"type": "integer"},
            {"type": "number"},
            SchemaPosition.RESPONSE,
            "res.amount",
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, BreakingChangeSeverity.BREAKING)

    def test_03_request_type_narrowing_nullable_to_non_null_is_breaking(self) -> None:
        engine = SchemaCompatibilityEngine()
        findings = engine.diff_schemas(
            {"type": "string", "nullable": True},
            {"type": "string"},
            SchemaPosition.REQUEST,
            "req.memo",
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, BreakingChangeSeverity.BREAKING)
        self.assertEqual(findings[0].rule_id, "SCH002")

    def test_04_response_type_narrowing_openapi31_union_is_non_breaking(self) -> None:
        engine = SchemaCompatibilityEngine()
        findings = engine.diff_schemas(
            {"type": ["string", "null"]},
            {"type": "string"},
            SchemaPosition.RESPONSE,
            "res.notes",
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, BreakingChangeSeverity.NON_BREAKING)

    def test_05_incompatible_type_change_always_breaking(self) -> None:
        engine = SchemaCompatibilityEngine()
        for pos in (SchemaPosition.REQUEST, SchemaPosition.RESPONSE, SchemaPosition.SHARED):
            findings = engine.diff_schemas({"type": "string"}, {"type": "boolean"}, pos, "field")
            self.assertEqual(findings[0].severity, BreakingChangeSeverity.BREAKING)
            self.assertEqual(findings[0].rule_id, "SCH003")

    def test_06_enum_addition_contravariant_vs_covariant(self) -> None:
        engine = SchemaCompatibilityEngine()
        req_findings = engine.diff_schemas(
            {"type": "string", "enum": ["USD", "EUR"]},
            {"type": "string", "enum": ["USD", "EUR", "GBP"]},
            SchemaPosition.REQUEST,
            "req.currency",
        )
        res_findings = engine.diff_schemas(
            {"type": "string", "enum": ["USD", "EUR"]},
            {"type": "string", "enum": ["USD", "EUR", "GBP"]},
            SchemaPosition.RESPONSE,
            "res.currency",
        )
        self.assertEqual(req_findings[0].severity, BreakingChangeSeverity.NON_BREAKING)
        self.assertEqual(res_findings[0].severity, BreakingChangeSeverity.BREAKING)

    def test_07_enum_removal_contravariant_vs_covariant(self) -> None:
        engine = SchemaCompatibilityEngine()
        req_findings = engine.diff_schemas(
            {"type": "string", "enum": ["USD", "EUR"]},
            {"type": "string", "enum": ["USD"]},
            SchemaPosition.REQUEST,
            "req.currency",
        )
        res_findings = engine.diff_schemas(
            {"type": "string", "enum": ["USD", "EUR"]},
            {"type": "string", "enum": ["USD"]},
            SchemaPosition.RESPONSE,
            "res.currency",
        )
        self.assertEqual(req_findings[0].severity, BreakingChangeSeverity.BREAKING)
        self.assertEqual(res_findings[0].severity, BreakingChangeSeverity.NON_BREAKING)

    def test_08_format_added_tightens_request_and_safe_in_response(self) -> None:
        engine = SchemaCompatibilityEngine()
        req = engine.diff_schemas(
            {"type": "string"},
            {"type": "string", "format": "uuid"},
            SchemaPosition.REQUEST,
            "req.id",
        )
        res = engine.diff_schemas(
            {"type": "string"},
            {"type": "string", "format": "uuid"},
            SchemaPosition.RESPONSE,
            "res.id",
        )
        self.assertEqual(req[0].severity, BreakingChangeSeverity.BREAKING)
        self.assertEqual(res[0].severity, BreakingChangeSeverity.NON_BREAKING)

    def test_09_format_changed_between_incompatible_formats_is_breaking(self) -> None:
        engine = SchemaCompatibilityEngine()
        findings = engine.diff_schemas(
            {"type": "string", "format": "date"},
            {"type": "string", "format": "date-time"},
            SchemaPosition.RESPONSE,
            "res.ts",
        )
        self.assertEqual(findings[0].severity, BreakingChangeSeverity.BREAKING)
        self.assertEqual(findings[0].rule_id, "SCH006")

    def test_10_bounds_tightening_and_relaxation_rules(self) -> None:
        engine = SchemaCompatibilityEngine()
        req_tight = engine.diff_schemas(
            {"type": "integer", "minimum": 1, "maximum": 100},
            {"type": "integer", "minimum": 5, "maximum": 50},
            SchemaPosition.REQUEST,
            "req.qty",
        )
        self.assertEqual(len(req_tight), 2)
        self.assertTrue(all(f.severity == BreakingChangeSeverity.BREAKING for f in req_tight))

        req_relax = engine.diff_schemas(
            {"type": "string", "minLength": 5, "maxLength": 20},
            {"type": "string", "minLength": 1, "maxLength": 50},
            SchemaPosition.REQUEST,
            "req.label",
        )
        self.assertEqual(len(req_relax), 2)
        self.assertTrue(
            all(f.severity == BreakingChangeSeverity.NON_BREAKING for f in req_relax)
        )

    def test_11_required_field_transitions_request_vs_response(self) -> None:
        engine = SchemaCompatibilityEngine()
        base_obj = {
            "type": "object",
            "required": ["a"],
            "properties": {"a": {"type": "string"}, "b": {"type": "string"}},
        }
        cand_obj = {
            "type": "object",
            "required": ["b"],
            "properties": {"a": {"type": "string"}, "b": {"type": "string"}},
        }
        req = engine.diff_schemas(base_obj, cand_obj, SchemaPosition.REQUEST, "req")
        by_rule_req = {f.rule_id: f.severity for f in req}
        self.assertEqual(by_rule_req["SCH018"], BreakingChangeSeverity.BREAKING)  # b required
        self.assertEqual(by_rule_req["SCH019"], BreakingChangeSeverity.NON_BREAKING)  # a optional

        res = engine.diff_schemas(base_obj, cand_obj, SchemaPosition.RESPONSE, "res")
        by_rule_res = {f.rule_id: f.severity for f in res}
        self.assertEqual(by_rule_res["SCH018"], BreakingChangeSeverity.NON_BREAKING)
        self.assertEqual(by_rule_res["SCH019"], BreakingChangeSeverity.BREAKING)

    def test_12_additional_properties_strictness_and_removed_request_field(self) -> None:
        engine = SchemaCompatibilityEngine()
        base_obj = {
            "type": "object",
            "properties": {"x": {"type": "string"}, "legacy": {"type": "string"}},
        }
        cand_obj = {
            "type": "object",
            "additionalProperties": False,
            "properties": {"x": {"type": "string"}},
        }
        findings = engine.diff_schemas(base_obj, cand_obj, SchemaPosition.REQUEST, "req")
        rules = {f.rule_id: f.severity for f in findings}
        self.assertEqual(rules["SCH013"], BreakingChangeSeverity.BREAKING)
        self.assertEqual(rules["SCH015"], BreakingChangeSeverity.BREAKING)

    def test_13_array_items_recursive_diff(self) -> None:
        engine = SchemaCompatibilityEngine()
        findings = engine.diff_schemas(
            {"type": "array", "items": {"type": "integer"}},
            {"type": "array", "items": {"type": "string"}},
            SchemaPosition.RESPONSE,
            "res.ids",
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "res.ids.items")
        self.assertEqual(findings[0].severity, BreakingChangeSeverity.BREAKING)

    def test_14_json_pointer_resolution_and_cycle_detection(self) -> None:
        doc = {
            "components": {
                "schemas": {
                    "A": {"$ref": "#/components/schemas/B"},
                    "B": {"$ref": "#/components/schemas/A"},
                    "Target": {"type": "integer"},
                }
            }
        }
        self.assertEqual(
            resolve_json_pointer(doc, "#/components/schemas/Target"), {"type": "integer"}
        )
        with self.assertRaises(ValueError):
            resolve_json_pointer(doc, "#/components/schemas/A")
        with self.assertRaises(ValueError):
            resolve_json_pointer(doc, "https://external.example/schema.json")


class TestOpenAPIContractAuditor(unittest.TestCase):
    """Tests 15-24: Full OpenAPI contract diffs, deprecation sunset, waivers, reports."""

    def test_15_identical_specs_pass_with_perfect_score(self) -> None:
        base = _sample_base_spec()
        auditor = OpenAPIContractAuditor()
        report = auditor.audit(base, _clone(base), reference_date=date(2026, 3, 1))
        self.assertEqual(report.decision, GateDecision.PASS)
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.score, 100)
        self.assertEqual(len(report.findings), 0)

    def test_16_additive_endpoint_and_optional_field_pass(self) -> None:
        base = _sample_base_spec()
        cand = _clone(base)
        cand["info"]["version"] = "1.1.0"
        cand["paths"]["/v1/health"] = {"get": {"responses": {"200": {"description": "OK"}}}}
        cand["components"]["schemas"]["InvoiceCreate"]["properties"]["reference_code"] = {
            "type": "string"
        }
        report = OpenAPIContractAuditor().audit(base, cand, reference_date=date(2026, 3, 1))
        self.assertEqual(report.decision, GateDecision.PASS)
        self.assertEqual(report.exit_code, 0)
        self.assertGreaterEqual(report.summary["non_breaking"], 2)

    def test_17_removing_active_undeprecated_endpoint_fails_gate(self) -> None:
        base = _sample_base_spec()
        cand = _clone(base)
        del cand["paths"]["/v1/invoices"]
        report = OpenAPIContractAuditor().audit(base, cand, reference_date=date(2026, 3, 1))
        self.assertEqual(report.decision, GateDecision.FAIL)
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(report.summary["breaking_unwaived"], 1)
        self.assertEqual(report.score, 75)

    def test_18_removing_deprecated_endpoint_before_sunset_is_breaking(self) -> None:
        base = _sample_base_spec()
        cand = _clone(base)
        del cand["paths"]["/v1/legacy-export"]
        report = OpenAPIContractAuditor().audit(base, cand, reference_date=date(2026, 5, 1))
        self.assertEqual(report.decision, GateDecision.FAIL)
        self.assertEqual(report.findings[0].rule_id, "DEP003")

    def test_19_removing_deprecated_endpoint_on_or_after_sunset_is_info_pass(self) -> None:
        base = _sample_base_spec()
        cand = _clone(base)
        del cand["paths"]["/v1/legacy-export"]
        report = OpenAPIContractAuditor().audit(base, cand, reference_date=date(2026, 6, 1))
        self.assertEqual(report.decision, GateDecision.PASS)
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.findings[0].rule_id, "DEP004")
        self.assertEqual(report.findings[0].severity, BreakingChangeSeverity.INFO)

    def test_20_new_deprecation_with_insufficient_sunset_notice_fails(self) -> None:
        base = _sample_base_spec()
        cand = _clone(base)
        cand["paths"]["/v1/invoices"]["post"]["deprecated"] = True
        cand["paths"]["/v1/invoices"]["post"]["x-sunset"] = "2026-04-01"
        policy = GatePolicy(
            deprecation_policy=DeprecationPolicy(
                min_sunset_notice_days=90,
                require_sunset_header=True,
                require_successor_link=True,
            )
        )
        report = OpenAPIContractAuditor(policy).audit(base, cand, reference_date=date(2026, 3, 1))
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("DEP002", rule_ids)
        self.assertIn("DEP005", rule_ids)
        self.assertIn("DEP006", rule_ids)
        self.assertEqual(report.decision, GateDecision.FAIL)

    def test_21_waiver_record_active_downgrades_gate_to_warn_while_expired_does_not(self) -> None:
        base = _sample_base_spec()
        cand = _clone(base)
        cand["components"]["schemas"]["InvoiceResponse"]["properties"]["status"]["enum"].append(
            "VOID"
        )

        active_waiver = WaiverRecord(
            waiver_id="WVR-2026-001",
            rule_id="SCH008",
            location_pattern=r"InvoiceResponse|status\.enum",
            approved_by="staff-architect",
            reason="Clients verified tolerant of VOID status.",
            expires_on=date(2026, 6, 30),
        )
        expired_waiver = WaiverRecord(
            waiver_id="WVR-2026-000",
            rule_id="SCH008",
            location_pattern=r"status\.enum",
            approved_by="staff-architect",
            reason="Expired exception",
            expires_on=date(2026, 2, 1),
        )

        auditor = OpenAPIContractAuditor()
        waived_report = auditor.audit(
            base, cand, waivers=[active_waiver], reference_date=date(2026, 3, 1)
        )
        self.assertEqual(waived_report.decision, GateDecision.WARN)
        self.assertEqual(waived_report.exit_code, 0)
        self.assertEqual(waived_report.summary["breaking_waived"], 1)

        expired_report = auditor.audit(
            base, cand, waivers=[expired_waiver], reference_date=date(2026, 3, 1)
        )
        self.assertEqual(expired_report.decision, GateDecision.FAIL)
        self.assertEqual(expired_report.exit_code, 2)

    def test_22_parameter_and_response_header_breaking_changes(self) -> None:
        base = _sample_base_spec()
        cand = _clone(base)
        cand["paths"]["/v1/invoices"]["post"]["parameters"][0]["required"] = True
        del cand["paths"]["/v1/invoices"]["post"]["responses"]["201"]["headers"]["X-Request-Id"]
        report = OpenAPIContractAuditor().audit(base, cand, reference_date=date(2026, 3, 1))
        rules = {f.rule_id for f in report.findings}
        self.assertIn("PAR002", rules)
        self.assertIn("RES002", rules)
        self.assertEqual(report.decision, GateDecision.FAIL)

    def test_23_warning_threshold_policy_triggers_exit_code_1(self) -> None:
        base = _sample_base_spec()
        cand = _clone(base)
        del cand["paths"]["/v1/invoices"]["post"]["parameters"][0]
        policy = GatePolicy(fail_on_breaking=True, fail_on_warning=False, max_warnings=0)
        report = OpenAPIContractAuditor(policy).audit(base, cand, reference_date=date(2026, 3, 1))
        self.assertEqual(report.decision, GateDecision.FAIL)
        self.assertEqual(report.exit_code, 1)

    def test_24_deterministic_json_markdown_and_rfc7807_exports(self) -> None:
        base = _sample_base_spec()
        cand = _clone(base)
        del cand["paths"]["/v1/invoices"]["post"]["responses"]["201"]
        report_a = OpenAPIContractAuditor().audit(base, cand, reference_date=date(2026, 3, 1))
        report_b = OpenAPIContractAuditor().audit(base, cand, reference_date=date(2026, 3, 1))

        self.assertEqual(report_a.to_json(), report_b.to_json())
        self.assertEqual(report_a.spec_fingerprint, canonical_fingerprint(cand))

        md = report_a.to_markdown()
        self.assertIn("API Contract Gate Report", md)
        self.assertIn("RES001", md)

        problem = report_a.to_rfc7807_problem()
        self.assertEqual(problem["status"], 422)
        self.assertEqual(problem["decision"], "FAIL")
        self.assertEqual(len(problem["violations"]), 1)


class TestDecimalCostAttributionAndAllocation(unittest.TestCase):
    """Tests 25-30: Exact Decimal math, ROUND_HALF_EVEN, zero float drift, overhead split."""

    def test_25_quantize_round_half_even_bankers_rounding(self) -> None:
        self.assertEqual(quantize_cents(Decimal("1.005")), Decimal("1.00"))
        self.assertEqual(quantize_cents(Decimal("1.015")), Decimal("1.02"))
        self.assertEqual(quantize_usd(Decimal("0.000000005")), Decimal("0.00000000"))
        self.assertEqual(quantize_usd(Decimal("0.000000015")), Decimal("0.00000002"))

    def test_26_exact_token_attribution_across_all_five_buckets(self) -> None:
        calc = DecimalCostCalculator()
        event = TokenUsageEvent(
            event_id="evt-001",
            timestamp_utc="2026-03-01T12:00:00Z",
            tenant_id="tenant-alpha",
            feature_id="contract-reviewer",
            environment="prod",
            provider="frontier-a",
            model_id="sonnet-4-standard",
            prompt_tokens=1000,
            completion_tokens=500,
            cache_write_tokens=2000,
            cache_read_tokens=10000,
            reasoning_tokens=400,
        )
        rec = calc.calculate(event)
        self.assertEqual(rec.input_cost_usd, Decimal("0.00300000"))
        self.assertEqual(rec.output_cost_usd, Decimal("0.00750000"))
        self.assertEqual(rec.cache_write_cost_usd, Decimal("0.00750000"))
        self.assertEqual(rec.cache_read_cost_usd, Decimal("0.00300000"))
        self.assertEqual(rec.reasoning_cost_usd, Decimal("0.00600000"))
        self.assertEqual(rec.total_cost_usd, Decimal("0.02700000"))
        self.assertEqual(rec.total_tokens, 13900)

    def test_27_zero_float_drift_over_ten_thousand_micro_events(self) -> None:
        calc = DecimalCostCalculator()
        # 10,000 events each costing exactly $0.00000030 (1 prompt token @ $0.30/1M)
        total = Decimal("0")
        for idx in range(10000):
            ev = TokenUsageEvent(
                event_id=f"micro-{idx}",
                timestamp_utc="2026-03-01T00:00:00Z",
                tenant_id="t1",
                feature_id="f1",
                environment="prod",
                provider="frontier-b",
                model_id="flash-2.5-workhorse",
                prompt_tokens=1,
                completion_tokens=0,
            )
            total += calc.calculate(ev).total_cost_usd
        # Binary float sum of 10000 * 0.0000003 drifts; Decimal is bit-exact 0.00300000
        self.assertEqual(total, Decimal("0.00300000"))

    def test_28_unknown_model_and_negative_tokens_raise_clean_errors(self) -> None:
        calc = DecimalCostCalculator()
        with self.assertRaises(ValueError):
            TokenUsageEvent(
                event_id="bad",
                timestamp_utc="2026-03-01T00:00:00Z",
                tenant_id="t1",
                feature_id="f1",
                environment="prod",
                provider="frontier-a",
                model_id="sonnet-4-standard",
                prompt_tokens=-1,
                completion_tokens=10,
            )
        with self.assertRaises(KeyError):
            calc.calculate(
                TokenUsageEvent(
                    event_id="e2",
                    timestamp_utc="2026-03-01T00:00:00Z",
                    tenant_id="t1",
                    feature_id="f1",
                    environment="prod",
                    provider="x",
                    model_id="nonexistent-model",
                    prompt_tokens=10,
                    completion_tokens=10,
                )
            )

    def test_29_largest_remainder_shared_overhead_reconciles_to_exact_total(self) -> None:
        overhead = Decimal("100.00000000")
        weights = {
            "tenant-a": Decimal("1"),
            "tenant-b": Decimal("1"),
            "tenant-c": Decimal("1"),
        }
        shares = DecimalCostCalculator.allocate_shared_overhead(overhead, weights)
        self.assertEqual(sum(shares.values(), Decimal("0")), overhead)
        self.assertEqual(shares["tenant-a"], Decimal("33.33333334"))
        self.assertEqual(shares["tenant-b"], Decimal("33.33333333"))
        self.assertEqual(shares["tenant-c"], Decimal("33.33333333"))

    def test_30_shared_overhead_rejects_zero_weights_and_negative_overhead(self) -> None:
        with self.assertRaises(ValueError):
            DecimalCostCalculator.allocate_shared_overhead(
                Decimal("-1"), {"t1": Decimal("1")}
            )
        with self.assertRaises(ValueError):
            DecimalCostCalculator.allocate_shared_overhead(
                Decimal("10"), {"t1": Decimal("0")}
            )


class TestPromptCacheROIAndTCOSimulator(unittest.TestCase):
    """Tests 31-36: Prompt cache breakeven & 36-month Cloud vs Local Ollama TCO."""

    def test_31_prompt_cache_breakeven_closed_form(self) -> None:
        pricing = default_pricing_catalog()["sonnet-4-standard"]
        # (3.75 - 3.00) / (3.00 - 0.30) = 0.75 / 2.70 = 0.27777778 hits per write
        hits = PromptCacheROICalculator.breakeven_hits(pricing)
        self.assertEqual(hits, Decimal("0.27777778"))

    def test_32_prompt_cache_profitable_high_hit_rate_vs_unprofitable_cold_miss(self) -> None:
        pricing = default_pricing_catalog()["sonnet-4-standard"]
        calc = PromptCacheROICalculator()

        warm = calc.evaluate(
            CacheScenario(
                pricing=pricing,
                cached_prefix_tokens=8000,
                dynamic_prompt_tokens=500,
                completion_tokens=400,
                ttl_minutes=Decimal("5"),
                requests_per_hour=Decimal("600"),
                cache_hit_ratio=Decimal("0.85"),
            )
        )
        self.assertTrue(warm.is_profitable)
        self.assertGreater(warm.monthly_net_savings_usd, Decimal("5000"))

        cold = calc.evaluate(
            CacheScenario(
                pricing=pricing,
                cached_prefix_tokens=8000,
                dynamic_prompt_tokens=500,
                completion_tokens=400,
                ttl_minutes=Decimal("5"),
                requests_per_hour=Decimal("6"),
                cache_hit_ratio=Decimal("0.10"),
            )
        )
        self.assertFalse(cold.is_profitable)
        self.assertLess(cold.net_savings_per_request_usd, Decimal("0"))

    def test_33_zero_write_premium_has_zero_breakeven_hits(self) -> None:
        pricing = default_pricing_catalog()["flagship-reasoning-pro"]
        self.assertEqual(PromptCacheROICalculator.breakeven_hits(pricing), Decimal("0"))

    def test_34_tco_simulator_finds_crossover_month_for_medium_workload(self) -> None:
        pricing = default_pricing_catalog()["sonnet-4-standard"]
        hardware = LocalHardwareProfile(
            profile_name="studio-192gb-node",
            hardware_capex_usd=Decimal("6500.00"),
            depreciation_months=36,
            salvage_value_usd=Decimal("1100.00"),
            idle_watts=Decimal("25"),
            load_watts=Decimal("220"),
            electricity_usd_per_kwh=Decimal("0.18"),
            monthly_ops_maintenance_usd=Decimal("75.00"),
            sustained_output_tokens_per_sec=Decimal("45"),
            utilization_cap=Decimal("0.75"),
        )
        workload = WorkloadProfile(
            monthly_input_tokens=150_000_000,
            monthly_output_tokens=30_000_000,
            cloud_pricing=pricing,
            monthly_growth_rate=Decimal("0.02"),
        )
        report = CloudVsLocalTCOSimulator().simulate(workload, hardware, horizon_months=36)
        self.assertIsNotNone(report.crossover_month)
        assert report.crossover_month is not None
        self.assertLessEqual(report.crossover_month, 12)
        self.assertGreater(report.net_savings_usd, Decimal("20000"))
        self.assertIsNone(report.capacity_saturated_month)
        md = report.to_markdown_table([1, 12, 24, 36])
        self.assertIn("| 36 |", md)

    def test_35_tco_simulator_detects_hardware_throughput_saturation(self) -> None:
        pricing = default_pricing_catalog()["flash-2.5-workhorse"]
        hardware = LocalHardwareProfile(
            profile_name="small-workstation",
            hardware_capex_usd=Decimal("2500.00"),
            depreciation_months=36,
            salvage_value_usd=Decimal("300.00"),
            idle_watts=Decimal("35"),
            load_watts=Decimal("350"),
            electricity_usd_per_kwh=Decimal("0.20"),
            monthly_ops_maintenance_usd=Decimal("50.00"),
            sustained_output_tokens_per_sec=Decimal("15"),
            utilization_cap=Decimal("0.75"),
        )
        workload = WorkloadProfile(
            monthly_input_tokens=50_000_000,
            monthly_output_tokens=20_000_000,
            cloud_pricing=pricing,
            monthly_growth_rate=Decimal("0.08"),
        )
        report = CloudVsLocalTCOSimulator().simulate(workload, hardware, horizon_months=36)
        self.assertIsNotNone(report.capacity_saturated_month)
        self.assertGreater(report.max_utilization_ratio, Decimal("0.75"))

    def test_36_tco_simulator_low_volume_never_crosses_over(self) -> None:
        pricing = default_pricing_catalog()["flash-2.5-workhorse"]
        hardware = LocalHardwareProfile(
            profile_name="dual-gpu-rig",
            hardware_capex_usd=Decimal("12000.00"),
            depreciation_months=36,
            salvage_value_usd=Decimal("2000.00"),
            idle_watts=Decimal("80"),
            load_watts=Decimal("700"),
            electricity_usd_per_kwh=Decimal("0.22"),
            monthly_ops_maintenance_usd=Decimal("120.00"),
            sustained_output_tokens_per_sec=Decimal("90"),
        )
        workload = WorkloadProfile(
            monthly_input_tokens=5_000_000,
            monthly_output_tokens=1_000_000,
            cloud_pricing=pricing,
        )
        report = CloudVsLocalTCOSimulator().simulate(workload, hardware, horizon_months=36)
        self.assertIsNone(report.crossover_month)
        self.assertLess(report.net_savings_usd, Decimal("0"))


class TestSpendCircuitBreaker(unittest.TestCase):
    """Tests 37-41: EWMA + Z-Score anomaly detection and CLOSED/OPEN/HALF_OPEN FSM."""

    def test_37_normal_baseline_remains_closed_and_allows_primary_model(self) -> None:
        cfg = CircuitBreakerConfig(hard_budget_cap_usd=Decimal("500.00"))
        cb = SpendCircuitBreaker(cfg, primary_model_id="sonnet-4-standard")
        for step in range(8):
            res = cb.evaluate_spend(Decimal("1.00"), now_epoch=1000.0 + step * 60)
            self.assertEqual(res.state, BreakerState.CLOSED)
            self.assertEqual(res.action, FallbackAction.ALLOW)
            self.assertEqual(res.recommended_model_id, "sonnet-4-standard")

    def test_38_spend_spike_trips_open_and_downgrades_to_fallback_model(self) -> None:
        cfg = CircuitBreakerConfig(
            hard_budget_cap_usd=Decimal("500.00"),
            z_score_threshold=Decimal("3.0"),
            min_baseline_samples=5,
            cooldown_seconds=300,
        )
        cb = SpendCircuitBreaker(cfg, primary_model_id="sonnet-4-standard")
        for step in range(6):
            cb.evaluate_spend(Decimal("2.00"), now_epoch=1000.0 + step * 10)

        spike = cb.evaluate_spend(Decimal("25.00"), now_epoch=1100.0)
        self.assertEqual(spike.state, BreakerState.OPEN)
        self.assertEqual(spike.action, FallbackAction.DOWNGRADE_MODEL)
        self.assertEqual(spike.recommended_model_id, cfg.fallback_model_id)
        self.assertGreaterEqual(spike.z_score, Decimal("3.0"))

        # Subsequent request during cooldown remains OPEN
        during_cd = cb.evaluate_spend(Decimal("1.50"), now_epoch=1200.0)
        self.assertEqual(during_cd.state, BreakerState.OPEN)
        self.assertEqual(during_cd.action, FallbackAction.DOWNGRADE_MODEL)

    def test_39_cooldown_transitions_open_to_half_open_and_recovers_to_closed(self) -> None:
        cfg = CircuitBreakerConfig(
            hard_budget_cap_usd=Decimal("500.00"),
            cooldown_seconds=300,
            half_open_probe_limit=2,
            min_baseline_samples=5,
        )
        cb = SpendCircuitBreaker(cfg)
        for step in range(5):
            cb.evaluate_spend(Decimal("1.00"), now_epoch=1000.0 + step)
        cb.evaluate_spend(Decimal("15.00"), now_epoch=1050.0)
        self.assertEqual(cb.state, BreakerState.OPEN)

        # After cooldown (1050 + 300 = 1350), first clean probe moves to HALF_OPEN
        probe1 = cb.evaluate_spend(Decimal("1.00"), now_epoch=1350.0)
        self.assertEqual(probe1.state, BreakerState.HALF_OPEN)
        self.assertEqual(probe1.action, FallbackAction.ALLOW)

        # Second clean probe completes recovery to CLOSED
        probe2 = cb.evaluate_spend(Decimal("1.00"), now_epoch=1360.0)
        self.assertEqual(probe2.state, BreakerState.CLOSED)
        self.assertEqual(probe2.action, FallbackAction.ALLOW)

    def test_40_half_open_anomaly_immediately_reopens_circuit(self) -> None:
        cfg = CircuitBreakerConfig(
            hard_budget_cap_usd=Decimal("500.00"),
            cooldown_seconds=120,
            half_open_probe_limit=3,
            min_baseline_samples=5,
        )
        cb = SpendCircuitBreaker(cfg)
        for step in range(5):
            cb.evaluate_spend(Decimal("1.00"), now_epoch=100.0 + step)
        cb.evaluate_spend(Decimal("20.00"), now_epoch=110.0)
        self.assertEqual(cb.state, BreakerState.OPEN)

        # Enter HALF_OPEN with one clean probe, then hit another spike
        self.assertEqual(
            cb.evaluate_spend(Decimal("1.00"), now_epoch=235.0).state, BreakerState.HALF_OPEN
        )
        relapse = cb.evaluate_spend(Decimal("18.00"), now_epoch=240.0)
        self.assertEqual(relapse.state, BreakerState.OPEN)
        self.assertEqual(relapse.action, FallbackAction.DOWNGRADE_MODEL)

    def test_41_hard_budget_cap_blocks_requests_until_period_reset(self) -> None:
        cfg = CircuitBreakerConfig(
            hard_budget_cap_usd=Decimal("10.00"),
            soft_warning_ratio=Decimal("0.80"),
            cooldown_seconds=60,
        )
        cb = SpendCircuitBreaker(cfg)
        soft = cb.evaluate_spend(Decimal("8.50"), now_epoch=100.0)
        self.assertEqual(soft.state, BreakerState.CLOSED)
        self.assertIn("Soft budget warning", soft.reason)

        breach = cb.evaluate_spend(Decimal("2.00"), now_epoch=110.0)
        self.assertEqual(breach.state, BreakerState.OPEN)
        self.assertEqual(breach.action, FallbackAction.BLOCK_REQUEST)

        # Even after cooldown, hard cap remains blocked until reset_period()
        still_blocked = cb.evaluate_spend(Decimal("0.10"), now_epoch=500.0)
        self.assertEqual(still_blocked.action, FallbackAction.BLOCK_REQUEST)

        cb.reset_period()
        fresh = cb.evaluate_spend(Decimal("1.00"), now_epoch=600.0)
        self.assertEqual(fresh.state, BreakerState.CLOSED)
        self.assertEqual(fresh.action, FallbackAction.ALLOW)


class TestSQLiteCostLedger(unittest.TestCase):
    """Tests 42-46: SQLite WAL mode, idempotency, multi-axis queries, CSV & JSONL exports."""

    def test_42_file_backed_ledger_enables_wal_and_persists_exact_decimals(self) -> None:
        calc = DecimalCostCalculator()
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "finops_ledger.sqlite3"
            ev = TokenUsageEvent(
                event_id="evt-wal-1",
                timestamp_utc="2026-03-01T10:00:00Z",
                tenant_id="acme",
                feature_id="doc-summary",
                environment="prod",
                provider="frontier-a",
                model_id="sonnet-4-standard",
                prompt_tokens=1234,
                completion_tokens=567,
            )
            rec = calc.calculate(ev)
            with SQLiteCostLedger(db_path) as ledger:
                self.assertEqual(ledger.journal_mode(), "wal")
                self.assertTrue(ledger.record(rec))
                # Duplicate insert must be idempotent
                self.assertFalse(ledger.record(rec))

            # Reopen connection to verify durable persistence
            with SQLiteCostLedger(db_path) as ledger2:
                self.assertEqual(ledger2.total_spend_usd(), rec.total_cost_usd)

    def test_43_batch_insert_and_tenant_feature_model_aggregations(self) -> None:
        calc = DecimalCostCalculator()
        events = [
            TokenUsageEvent(
                event_id="b1",
                timestamp_utc="2026-03-01T08:00:00Z",
                tenant_id="t-alpha",
                feature_id="chat",
                environment="prod",
                provider="frontier-a",
                model_id="sonnet-4-standard",
                prompt_tokens=10000,
                completion_tokens=2000,
            ),
            TokenUsageEvent(
                event_id="b2",
                timestamp_utc="2026-03-02T08:00:00Z",
                tenant_id="t-alpha",
                feature_id="rag",
                environment="prod",
                provider="frontier-b",
                model_id="flash-2.5-workhorse",
                prompt_tokens=100000,
                completion_tokens=10000,
            ),
            TokenUsageEvent(
                event_id="b3",
                timestamp_utc="2026-03-03T08:00:00Z",
                tenant_id="t-beta",
                feature_id="chat",
                environment="staging",
                provider="frontier-a",
                model_id="sonnet-4-standard",
                prompt_tokens=5000,
                completion_tokens=1000,
            ),
        ]
        records = [calc.calculate(e) for e in events]
        with SQLiteCostLedger(":memory:") as ledger:
            inserted = ledger.record_batch(records)
            self.assertEqual(inserted, 3)

            by_tenant_prod = ledger.query_by_tenant(environment="prod")
            self.assertEqual(list(by_tenant_prod.keys()), ["t-alpha"])
            self.assertEqual(
                by_tenant_prod["t-alpha"],
                records[0].total_cost_usd + records[1].total_cost_usd,
            )

            by_feature = ledger.query_by_feature(tenant_id="t-alpha")
            self.assertEqual(by_feature["chat"], records[0].total_cost_usd)
            self.assertEqual(by_feature["rag"], records[1].total_cost_usd)

            by_model = ledger.query_by_model()
            self.assertEqual(
                by_model["sonnet-4-standard"],
                records[0].total_cost_usd + records[2].total_cost_usd,
            )

    def test_44_date_range_filtering_on_tenant_queries(self) -> None:
        calc = DecimalCostCalculator()
        records = [
            calc.calculate(
                TokenUsageEvent(
                    event_id=f"d-{day}",
                    timestamp_utc=f"2026-03-0{day}T12:00:00Z",
                    tenant_id="t-window",
                    feature_id="search",
                    environment="prod",
                    provider="frontier-b",
                    model_id="flash-2.5-workhorse",
                    prompt_tokens=1_000_000,
                    completion_tokens=0,
                )
            )
            for day in (1, 2, 3)
        ]
        with SQLiteCostLedger(":memory:") as ledger:
            ledger.record_batch(records)
            windowed = ledger.query_by_tenant(
                start_utc="2026-03-02T00:00:00Z",
                end_utc="2026-03-02T23:59:59Z",
            )
            self.assertEqual(windowed["t-window"], Decimal("0.30000000"))

    def test_45_chargeback_csv_and_audit_jsonl_exports(self) -> None:
        calc = DecimalCostCalculator()
        rec = calc.calculate(
            TokenUsageEvent(
                event_id="exp-1",
                timestamp_utc="2026-03-10T09:00:00Z",
                tenant_id="org-north",
                feature_id="copilot",
                environment="prod",
                provider="frontier-a",
                model_id="sonnet-4-standard",
                prompt_tokens=1_000_000,
                completion_tokens=100_000,
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "chargeback.csv"
            jsonl_path = Path(tmp) / "audit.jsonl"
            with SQLiteCostLedger(":memory:") as ledger:
                ledger.record(rec)
                csv_text = ledger.generate_chargeback_csv(output_path=csv_path)
                exported_count = ledger.export_audit_jsonl(jsonl_path)

            self.assertEqual(exported_count, 1)
            self.assertIn("org-north,4.50000000,4.50", csv_text)
            self.assertEqual(csv_path.read_text(encoding="utf-8"), csv_text)
            parsed = json.loads(jsonl_path.read_text(encoding="utf-8").strip())
            self.assertEqual(parsed["event_id"], "exp-1")
            self.assertEqual(parsed["total_cost_usd"], "4.50000000")

    def test_46_end_to_end_pipeline_ledger_plus_circuit_breaker(self) -> None:
        calc = DecimalCostCalculator()
        breaker = SpendCircuitBreaker(
            CircuitBreakerConfig(
                hard_budget_cap_usd=Decimal("5.00"),
                min_baseline_samples=5,
                z_score_threshold=Decimal("3.0"),
            )
        )
        with SQLiteCostLedger(":memory:") as ledger:
            for idx in range(5):
                rec = calc.calculate(
                    TokenUsageEvent(
                        event_id=f"e2e-{idx}",
                        timestamp_utc=f"2026-03-15T10:0{idx}:00Z",
                        tenant_id="tenant-e2e",
                        feature_id="assistant",
                        environment="prod",
                        provider="frontier-b",
                        model_id="flash-2.5-workhorse",
                        prompt_tokens=100_000,
                        completion_tokens=20_000,
                    )
                )
                ledger.record(rec)
                decision = breaker.evaluate_spend(rec.total_cost_usd, now_epoch=2000.0 + idx * 60)
                self.assertEqual(decision.action, FallbackAction.ALLOW)

            # Inject a sudden expensive reasoning burst
            burst = calc.calculate(
                TokenUsageEvent(
                    event_id="e2e-burst",
                    timestamp_utc="2026-03-15T10:10:00Z",
                    tenant_id="tenant-e2e",
                    feature_id="assistant",
                    environment="prod",
                    provider="frontier-a",
                    model_id="sonnet-4-standard",
                    prompt_tokens=200_000,
                    completion_tokens=100_000,
                )
            )
            ledger.record(burst)
            burst_eval = breaker.evaluate_spend(burst.total_cost_usd, now_epoch=2400.0)
            self.assertEqual(burst_eval.state, BreakerState.OPEN)
            self.assertEqual(burst_eval.action, FallbackAction.DOWNGRADE_MODEL)
            self.assertEqual(ledger.total_spend_usd(), breaker.cumulative_spend_usd)


if __name__ == "__main__":
    unittest.main()
