#!/usr/bin/env python3
"""Comprehensive unit test suite for OpenAPI 3.1 contract governance & deterministic mock server."""

from __future__ import annotations

import copy
import datetime
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import openapi_contract_diff as diff_mod
import openapi_deterministic_mock as mock_mod


def make_base_contract() -> dict[str, Any]:
    """Return a clean baseline OpenAPI 3.1 contract for test mutations."""
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Orders Platform API",
            "version": "1.2.3",
            "description": "Order lifecycle service",
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
                "oauth2": {
                    "type": "oauth2",
                    "flows": {"clientCredentials": {"tokenUrl": "https://auth.example.org/token", "scopes": {}}},
                },
            },
            "schemas": {
                "OrderStatus": {
                    "type": "string",
                    "enum": ["pending", "paid", "shipped"],
                },
                "OrderCreate": {
                    "type": "object",
                    "required": ["customerId", "amount"],
                    "properties": {
                        "customerId": {"type": "string", "format": "uuid", "minLength": 5, "maxLength": 64},
                        "amount": {"type": "number", "minimum": 1.0, "maximum": 10000.0},
                        "currency": {"type": "string", "enum": ["USD", "EUR", "GBP"]},
                        "note": {"type": ["string", "null"], "maxLength": 200},
                        "tags": {
                            "type": "array",
                            "minItems": 0,
                            "maxItems": 10,
                            "items": {"type": "string"},
                        },
                    },
                },
                "Order": {
                    "type": "object",
                    "required": ["id", "customerId", "status", "totalCents"],
                    "properties": {
                        "id": {"type": "string", "format": "uuid"},
                        "customerId": {"type": "string", "format": "uuid"},
                        "status": {"$ref": "#/components/schemas/OrderStatus"},
                        "totalCents": {"type": "integer", "minimum": 0},
                        "email": {"type": "string", "format": "email"},
                        "createdAt": {"type": "string", "format": "date-time"},
                    },
                },
            },
        },
        "paths": {
            "/orders": {
                "get": {
                    "summary": "List orders",
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {
                            "name": "limit",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer", "minimum": 1, "maximum": 100},
                        },
                        {
                            "name": "X-Tenant-Id",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string", "minLength": 3},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Order list",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["items"],
                                        "properties": {
                                            "items": {
                                                "type": "array",
                                                "items": {"$ref": "#/components/schemas/Order"},
                                            }
                                        },
                                    }
                                }
                            },
                        }
                    },
                },
                "post": {
                    "summary": "Create order",
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/OrderCreate"},
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Order"},
                                }
                            },
                        },
                        "400": {"description": "Bad Request"},
                    },
                },
            },
            "/orders/{orderId}": {
                "parameters": [
                    {
                        "name": "orderId",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "format": "uuid"},
                    }
                ],
                "get": {
                    "summary": "Fetch order",
                    "responses": {
                        "200": {
                            "description": "Single order",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Order"},
                                }
                            },
                        }
                    },
                },
                "delete": {
                    "summary": "Cancel order",
                    "deprecated": True,
                    "x-sunset": "2026-12-31",
                    "responses": {
                        "204": {"description": "No Content"},
                    },
                },
            },
        },
    }


class TestYamlAndPointerParsing(unittest.TestCase):
    """Tests 1-10: Lightweight YAML/JSON parser & RFC 6901 $ref resolution."""

    def test_01_parse_json_document(self) -> None:
        raw = json.dumps(make_base_contract())
        doc = diff_mod.parse_openapi_text(raw)
        self.assertEqual(doc["openapi"], "3.1.0")
        self.assertEqual(doc["info"]["version"], "1.2.3")

    def test_02_parse_yaml_nested_mappings_and_sequences(self) -> None:
        yaml_text = """
        ---
        openapi: 3.1.0
        info:
          title: Billing API # trailing comment
          version: "2.0.0"
          description: |
            Line one of description
            Line two with # not a comment
        paths:
          /invoices:
            get:
              parameters:
                - name: status
                  in: query
                  required: false
                  schema:
                    type: [string, "null"]
                    enum: [open, paid]
              responses:
                "200":
                  description: >
                    Folded summary
                    for invoice list
        """
        doc = diff_mod.parse_openapi_text(yaml_text)
        self.assertEqual(doc["openapi"], "3.1.0")
        self.assertEqual(doc["info"]["title"], "Billing API")
        self.assertIn("Line two with # not a comment", doc["info"]["description"])
        param = doc["paths"]["/invoices"]["get"]["parameters"][0]
        self.assertEqual(param["name"], "status")
        self.assertEqual(param["schema"]["type"], ["string", "null"])
        self.assertEqual(param["schema"]["enum"], ["open", "paid"])
        self.assertEqual(doc["paths"]["/invoices"]["get"]["responses"]["200"]["description"], "Folded summary for invoice list")

    def test_03_parse_yaml_flow_dict_and_scalars(self) -> None:
        yaml_text = """
        openapi: 3.1.0
        meta: {enabled: true, disabled: false, empty: null, ratio: 3.14, count: -7, hash_str: "a # b"}
        empty_list: []
        empty_map: {}
        """
        doc = diff_mod.parse_openapi_text(yaml_text)
        self.assertIs(doc["meta"]["enabled"], True)
        self.assertIs(doc["meta"]["disabled"], False)
        self.assertIsNone(doc["meta"]["empty"])
        self.assertAlmostEqual(doc["meta"]["ratio"], 3.14)
        self.assertEqual(doc["meta"]["count"], -7)
        self.assertEqual(doc["meta"]["hash_str"], "a # b")
        self.assertEqual(doc["empty_list"], [])
        self.assertEqual(doc["empty_map"], {})

    def test_04_parse_yaml_rejects_tabs_and_empty_doc(self) -> None:
        tabbed_yaml = "\n".join(["openapi: 3.1.0", "\tinfo:", "\t\ttitle: Bad"])
        with self.assertRaises(ValueError):
            diff_mod.parse_openapi_text(tabbed_yaml)
        with self.assertRaises(ValueError):
            diff_mod.parse_openapi_text("   \n  ")

    def test_05_rfc6901_pointer_escaping(self) -> None:
        doc = {
            "paths": {
                "/v1/items~raw": {
                    "get": {"summary": "Escaped key lookup"}
                }
            }
        }
        resolver = diff_mod.JsonPointerResolver(doc)
        target = resolver.resolve_pointer("#/paths/~1v1~1items~0raw/get/summary")
        self.assertEqual(target, "Escaped key lookup")

    def test_06_openapi31_ref_sibling_keywords_merged(self) -> None:
        doc = {
            "components": {
                "schemas": {
                    "BaseId": {"type": "string", "format": "uuid", "description": "base"},
                }
            },
            "target": {
                "$ref": "#/components/schemas/BaseId",
                "description": "overridden sibling",
                "deprecated": True,
            },
        }
        resolver = diff_mod.JsonPointerResolver(doc)
        resolved = resolver.dereference(doc)
        self.assertEqual(resolved["target"]["format"], "uuid")
        self.assertEqual(resolved["target"]["description"], "overridden sibling")
        self.assertIs(resolved["target"]["deprecated"], True)

    def test_07_direct_circular_ref_guard(self) -> None:
        doc = {
            "components": {
                "schemas": {
                    "TreeNode": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "children": {
                                "type": "array",
                                "items": {"$ref": "#/components/schemas/TreeNode"},
                            },
                        },
                    }
                }
            }
        }
        resolver = diff_mod.JsonPointerResolver(doc)
        resolved = resolver.dereference(doc)
        self.assertIn("#/components/schemas/TreeNode", resolver.circular_refs)
        node_items = resolved["components"]["schemas"]["TreeNode"]["properties"]["children"]["items"]
        self.assertEqual(node_items["x-circular-ref"], "#/components/schemas/TreeNode")

    def test_08_indirect_mutual_circular_ref_guard(self) -> None:
        doc = {
            "components": {
                "schemas": {
                    "Author": {"type": "object", "properties": {"book": {"$ref": "#/components/schemas/Book"}}},
                    "Book": {"type": "object", "properties": {"author": {"$ref": "#/components/schemas/Author"}}},
                }
            }
        }
        resolver = diff_mod.JsonPointerResolver(doc)
        resolved = resolver.dereference(doc)
        self.assertTrue(len(resolver.circular_refs) >= 1)
        self.assertIn("x-circular-ref", resolved["components"]["schemas"]["Author"]["properties"]["book"]["properties"]["author"])

    def test_09_missing_pointer_raises_key_error(self) -> None:
        resolver = diff_mod.JsonPointerResolver({"components": {}})
        with self.assertRaises(KeyError):
            resolver.resolve_pointer("#/components/schemas/DoesNotExist")

    def test_10_external_pointer_rejected_offline(self) -> None:
        resolver = diff_mod.JsonPointerResolver({})
        with self.assertRaises(ValueError):
            resolver.resolve_pointer("https://remote.example.org/schema.json")


class TestBreakingChangeTaxonomy(unittest.TestCase):
    """Tests 11-36: Exhaustive verification of rules OAPI-001 through OAPI-024."""

    def setUp(self) -> None:
        self.engine = diff_mod.OpenAPIContractDiffEngine(
            reference_date=datetime.date(2026, 6, 1),
            min_sunset_days=30,
        )

    def _rule_ids(self, report: diff_mod.DiffReport) -> list[str]:
        return [f.rule_id for f in report.findings]

    def test_11_identical_contracts_emit_zero_findings(self) -> None:
        base = make_base_contract()
        report = self.engine.compare(base, copy.deepcopy(base))
        self.assertEqual(report.breaking_count, 0)
        self.assertEqual(report.warning_count, 0)
        self.assertEqual(report.semver_bump, "NONE")
        self.assertEqual(report.recommended_version, "1.2.3")

    def test_12_oapi_001_path_removed_and_oapi_021_no_deprecation(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        del target["paths"]["/orders"]
        report = self.engine.compare(base, target)
        ids = self._rule_ids(report)
        self.assertIn("OAPI-001", ids)
        self.assertIn("OAPI-021", ids)
        self.assertEqual(report.semver_bump, "MAJOR")

    def test_13_oapi_002_method_removed(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        del target["paths"]["/orders"]["post"]
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-002", self._rule_ids(report))
        self.assertEqual(report.semver_bump, "MAJOR")

    def test_14_oapi_003_required_request_parameter_added(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        target["paths"]["/orders"]["get"]["parameters"].append(
            {"name": "region", "in": "query", "required": True, "schema": {"type": "string"}}
        )
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-003", self._rule_ids(report))

    def test_15_optional_request_parameter_added_is_non_breaking(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        target["paths"]["/orders"]["get"]["parameters"].append(
            {"name": "cursor", "in": "query", "required": False, "schema": {"type": "string"}}
        )
        report = self.engine.compare(base, target)
        self.assertEqual(report.breaking_count, 0)
        self.assertIn("OAPI-023", self._rule_ids(report))
        self.assertEqual(report.semver_bump, "MINOR")
        self.assertEqual(report.recommended_version, "1.3.0")

    def test_16_oapi_004_optional_parameter_became_required(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        target["paths"]["/orders"]["get"]["parameters"][0]["required"] = True
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-004", self._rule_ids(report))

    def test_17_oapi_005_parameter_removed_and_relocated(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        target["paths"]["/orders"]["get"]["parameters"][0]["in"] = "header"
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-005", self._rule_ids(report))

        target2 = copy.deepcopy(base)
        target2["paths"]["/orders"]["get"]["parameters"].pop(0)
        report2 = self.engine.compare(base, target2)
        self.assertIn("OAPI-005", self._rule_ids(report2))

    def test_18_oapi_006_request_body_became_required(self) -> None:
        base = make_base_contract()
        base["paths"]["/orders"]["post"]["requestBody"]["required"] = False
        target = copy.deepcopy(base)
        target["paths"]["/orders"]["post"]["requestBody"]["required"] = True
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-006", self._rule_ids(report))

    def test_19_oapi_007_request_media_type_removed(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        target["paths"]["/orders"]["post"]["requestBody"]["content"] = {
            "application/xml": {"schema": {"type": "object"}}
        }
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-007", self._rule_ids(report))

    def test_20_oapi_008_required_request_property_added(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        target["components"]["schemas"]["OrderCreate"]["properties"]["idempotencyKey"] = {"type": "string"}
        target["components"]["schemas"]["OrderCreate"]["required"].append("idempotencyKey")
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-008", self._rule_ids(report))

    def test_21_oapi_009_request_type_narrowed_vs_widened(self) -> None:
        base = make_base_contract()
        target_narrow = copy.deepcopy(base)
        target_narrow["components"]["schemas"]["OrderCreate"]["properties"]["amount"]["type"] = "integer"
        report_narrow = self.engine.compare(base, target_narrow)
        self.assertIn("OAPI-009", self._rule_ids(report_narrow))

        # Widening integer -> number in request is contravariant-safe
        base_int = copy.deepcopy(base)
        base_int["components"]["schemas"]["OrderCreate"]["properties"]["amount"]["type"] = "integer"
        target_num = copy.deepcopy(base_int)
        target_num["components"]["schemas"]["OrderCreate"]["properties"]["amount"]["type"] = "number"
        report_wide = self.engine.compare(base_int, target_num)
        self.assertEqual(report_wide.breaking_count, 0)

    def test_22_oapi_010_request_enum_removed_vs_added(self) -> None:
        base = make_base_contract()
        target_rem = copy.deepcopy(base)
        target_rem["components"]["schemas"]["OrderCreate"]["properties"]["currency"]["enum"] = ["USD", "EUR"]
        report_rem = self.engine.compare(base, target_rem)
        self.assertIn("OAPI-010", self._rule_ids(report_rem))

        target_add = copy.deepcopy(base)
        target_add["components"]["schemas"]["OrderCreate"]["properties"]["currency"]["enum"].append("JPY")
        report_add = self.engine.compare(base, target_add)
        self.assertEqual(report_add.breaking_count, 0)

    def test_23_oapi_011_request_constraints_tightened(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        props = target["components"]["schemas"]["OrderCreate"]["properties"]
        props["amount"]["minimum"] = 5.0
        props["amount"]["maximum"] = 5000.0
        props["customerId"]["minLength"] = 10
        props["customerId"]["maxLength"] = 36
        props["customerId"]["pattern"] = "^[a-f0-9-]+$"
        props["tags"]["minItems"] = 1
        props["tags"]["maxItems"] = 5
        target["components"]["schemas"]["OrderCreate"]["additionalProperties"] = False
        report = self.engine.compare(base, target)
        oapi_011_count = sum(1 for f in report.findings if f.rule_id == "OAPI-011")
        self.assertEqual(oapi_011_count, 8)

    def test_24_request_constraints_relaxed_is_compatible(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        props = target["components"]["schemas"]["OrderCreate"]["properties"]
        props["amount"]["minimum"] = 0.01
        props["amount"]["maximum"] = 50000.0
        props["customerId"]["minLength"] = 1
        props["customerId"]["maxLength"] = 128
        report = self.engine.compare(base, target)
        self.assertEqual(report.breaking_count, 0)

    def test_25_oapi_012_response_status_code_removed(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        del target["paths"]["/orders"]["post"]["responses"]["400"]
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-012", self._rule_ids(report))

    def test_26_oapi_013_response_media_type_removed(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        target["paths"]["/orders/{orderId}"]["get"]["responses"]["200"]["content"] = {
            "application/hal+json": {"schema": {"$ref": "#/components/schemas/Order"}}
        }
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-013", self._rule_ids(report))

    def test_27_oapi_014_response_property_removed_and_demoted(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        del target["components"]["schemas"]["Order"]["properties"]["email"]
        target["components"]["schemas"]["Order"]["required"].remove("totalCents")
        report = self.engine.compare(base, target)
        oapi_014 = [f for f in report.findings if f.rule_id == "OAPI-014"]
        self.assertGreaterEqual(len(oapi_014), 2)

    def test_28_oapi_015_response_type_widened_vs_narrowed(self) -> None:
        base = make_base_contract()
        target_wide = copy.deepcopy(base)
        target_wide["components"]["schemas"]["Order"]["properties"]["totalCents"]["type"] = "number"
        report_wide = self.engine.compare(base, target_wide)
        self.assertIn("OAPI-015", self._rule_ids(report_wide))

        # Covariant narrowing in response (number -> integer) is safe
        base_num = copy.deepcopy(base)
        base_num["components"]["schemas"]["Order"]["properties"]["totalCents"]["type"] = "number"
        target_int = copy.deepcopy(base_num)
        target_int["components"]["schemas"]["Order"]["properties"]["totalCents"]["type"] = "integer"
        report_narrow = self.engine.compare(base_num, target_int)
        self.assertEqual(report_narrow.breaking_count, 0)

    def test_29_oapi_016_response_enum_value_added(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        target["components"]["schemas"]["OrderStatus"]["enum"].append("refunded")
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-016", self._rule_ids(report))

    def test_30_oapi_017_path_template_param_renamed_not_deleted(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        item = target["paths"].pop("/orders/{orderId}")
        item["parameters"][0]["name"] = "id"
        target["paths"]["/orders/{id}"] = item
        report = self.engine.compare(base, target)
        ids = self._rule_ids(report)
        self.assertIn("OAPI-017", ids)
        self.assertNotIn("OAPI-001", ids)

    def test_31_oapi_018_security_tightened_and_scheme_removed(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        # Previously public GET /orders/{orderId} now requires auth
        target["paths"]["/orders/{orderId}"]["get"]["security"] = [{"bearerAuth": []}]
        # Adding required scope to existing auth breaks existing tokens
        target["paths"]["/orders"]["get"]["security"] = [{"bearerAuth": ["orders:read"]}]
        report = self.engine.compare(base, target)
        oapi_018 = [f for f in report.findings if f.rule_id == "OAPI-018"]
        self.assertEqual(len(oapi_018), 2)

        # Adding an OR alternative auth scheme is backward compatible
        target_ok = copy.deepcopy(base)
        target_ok["paths"]["/orders"]["get"]["security"] = [{"bearerAuth": []}, {"oauth2": ["orders:read"]}]
        report_ok = self.engine.compare(base, target_ok)
        self.assertEqual(report_ok.breaking_count, 0)

    def test_32_oapi_019_nullability_variance_request_and_response(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        # Request removes nullability -> breaking
        target["components"]["schemas"]["OrderCreate"]["properties"]["note"]["type"] = "string"
        # Response adds nullability via legacy nullable: true -> breaking
        target["components"]["schemas"]["Order"]["properties"]["email"]["nullable"] = True
        report = self.engine.compare(base, target)
        oapi_019 = [f for f in report.findings if f.rule_id == "OAPI-019"]
        self.assertGreaterEqual(len(oapi_019), 2)

    def test_33_oapi_020_and_021_deprecation_sunset_governance(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        # Missing x-sunset -> OAPI-020
        target["paths"]["/orders"]["get"]["deprecated"] = True
        # Short sunset (< 30 days from 2026-06-01) -> OAPI-021
        target["paths"]["/orders/{orderId}"]["delete"]["x-sunset"] = "2026-06-15"
        # Malformed x-sunset -> OAPI-021
        target["paths"]["/orders"]["post"]["deprecated"] = True
        target["paths"]["/orders"]["post"]["x-sunset"] = "not-a-date"
        report = self.engine.compare(base, target)
        ids = self._rule_ids(report)
        self.assertIn("OAPI-020", ids)
        self.assertEqual(ids.count("OAPI-021"), 2)

    def test_34_oapi_022_union_oneof_variance_asymmetry(self) -> None:
        base = make_base_contract()
        base["components"]["schemas"]["OrderCreate"]["properties"]["payment"] = {
            "oneOf": [
                {"type": "object", "properties": {"cardToken": {"type": "string"}}, "required": ["cardToken"]},
                {"type": "object", "properties": {"iban": {"type": "string"}}, "required": ["iban"]},
            ]
        }
        base["components"]["schemas"]["Order"]["properties"]["receipt"] = {
            "anyOf": [
                {"type": "object", "properties": {"pdfUrl": {"type": "string"}}},
            ]
        }
        target = copy.deepcopy(base)
        # Request drops a oneOf variant -> breaking
        target["components"]["schemas"]["OrderCreate"]["properties"]["payment"]["oneOf"].pop(1)
        # Response adds a new anyOf variant -> breaking
        target["components"]["schemas"]["Order"]["properties"]["receipt"]["anyOf"].append(
            {"type": "object", "properties": {"xmlBody": {"type": "string"}}}
        )
        report = self.engine.compare(base, target)
        oapi_022 = [f for f in report.findings if f.rule_id == "OAPI-022"]
        self.assertGreaterEqual(len(oapi_022), 2)

    def test_35_allof_composition_flattening(self) -> None:
        base = make_base_contract()
        base["components"]["schemas"]["OrderCreate"] = {
            "allOf": [
                {"type": "object", "required": ["customerId"], "properties": {"customerId": {"type": "string"}}},
                {"type": "object", "properties": {"amount": {"type": "number"}}},
            ]
        }
        target = copy.deepcopy(base)
        target["components"]["schemas"]["OrderCreate"]["allOf"][1]["required"] = ["amount"]
        report = self.engine.compare(base, target)
        self.assertIn("OAPI-008", self._rule_ids(report))

    def test_36_oapi_024_metadata_patch_recommends_patch_bump(self) -> None:
        base = make_base_contract()
        target = copy.deepcopy(base)
        target["info"]["description"] = "Updated API description"
        report = self.engine.compare(base, target)
        self.assertEqual(report.breaking_count, 0)
        self.assertIn("OAPI-024", self._rule_ids(report))
        self.assertEqual(report.semver_bump, "PATCH")
        self.assertEqual(report.recommended_version, "1.2.4")


class TestReportsAndCLIGate(unittest.TestCase):
    """Tests 37-42: JSON, Markdown PR, SARIF 2.1.0 outputs and CLI exit codes."""

    def test_37_render_json_report_structure(self) -> None:
        engine = diff_mod.OpenAPIContractDiffEngine()
        base = make_base_contract()
        target = copy.deepcopy(base)
        del target["paths"]["/orders/{orderId}"]["delete"]
        report = engine.compare(base, target)
        payload = json.loads(diff_mod.render_json_report(report))
        self.assertEqual(payload["summary"]["breaking"], 1)
        self.assertEqual(payload["summary"]["semver_bump"], "MAJOR")
        self.assertEqual(payload["summary"]["recommended_version"], "2.0.0")

    def test_38_render_markdown_pr_summary(self) -> None:
        engine = diff_mod.OpenAPIContractDiffEngine()
        base = make_base_contract()
        target = copy.deepcopy(base)
        del target["paths"]["/orders"]["post"]
        report = engine.compare(base, target)
        md = diff_mod.render_markdown_pr_summary(report)
        self.assertIn("FAIL (Breaking Changes Detected)", md)
        self.assertIn("`OAPI-002`", md)
        self.assertIn("Required Remediation Actions", md)

    def test_39_render_sarif_2_1_0_schema_compliance(self) -> None:
        engine = diff_mod.OpenAPIContractDiffEngine()
        base = make_base_contract()
        target = copy.deepcopy(base)
        target["components"]["schemas"]["OrderCreate"]["required"].append("currency")
        report = engine.compare(base, target)
        sarif = json.loads(diff_mod.render_sarif_2_1_0(report, target_uri="specs/orders.yaml"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertGreaterEqual(len(driver["rules"]), 22)
        results = sarif["runs"][0]["results"]
        self.assertTrue(any(r["ruleId"] == "OAPI-008" and r["level"] == "error" for r in results))
        self.assertEqual(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "specs/orders.yaml",
        )

    def test_40_cli_exit_code_0_on_compatible_spec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "base.json"
            p2 = Path(tmp) / "target.json"
            out = Path(tmp) / "report.sarif"
            base = make_base_contract()
            target = copy.deepcopy(base)
            target["paths"]["/health"] = {"get": {"responses": {"200": {"description": "OK"}}}}
            p1.write_text(json.dumps(base), encoding="utf-8")
            p2.write_text(json.dumps(target), encoding="utf-8")
            rc = diff_mod.main([str(p1), str(p2), "--format", "sarif", "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue(out.is_file())

    def test_41_cli_exit_code_1_on_breaking_and_2_on_strict_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "base.json"
            p2 = Path(tmp) / "target_break.json"
            p3 = Path(tmp) / "target_warn.json"
            base = make_base_contract()
            broken = copy.deepcopy(base)
            del broken["paths"]["/orders"]["post"]
            warned = copy.deepcopy(base)
            warned["paths"]["/orders"]["get"]["deprecated"] = True
            p1.write_text(json.dumps(base), encoding="utf-8")
            p2.write_text(json.dumps(broken), encoding="utf-8")
            p3.write_text(json.dumps(warned), encoding="utf-8")

            out_file = Path(tmp) / "out.json"
            self.assertEqual(diff_mod.main([str(p1), str(p2), "--format", "json", "--output", str(out_file)]), 1)
            self.assertEqual(diff_mod.main([str(p1), str(p3), "--output", str(out_file)]), 0)
            self.assertEqual(diff_mod.main([str(p1), str(p3), "--strict-governance", "--output", str(out_file)]), 2)

    def test_42_cli_exit_code_3_on_missing_file_or_bad_date(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "base.json"
            p1.write_text(json.dumps(make_base_contract()), encoding="utf-8")
            self.assertEqual(diff_mod.main([str(p1), str(Path(tmp) / "nope.json")]), 3)
            self.assertEqual(diff_mod.main([str(p1), str(p1), "--reference-date", "bad-date"]), 3)


class TestDeterministicSynthesizerAndMockRouter(unittest.TestCase):
    """Tests 43-58: SHA-256 PRNG, schema synthesis, RFC 9457 validation, mock router & HTTP server."""

    def test_43_sha256_prng_bit_exact_reproducibility(self) -> None:
        g1 = mock_mod.Sha256DeterministicPRNG("seed-alpha")
        g2 = mock_mod.Sha256DeterministicPRNG("seed-alpha")
        g3 = mock_mod.Sha256DeterministicPRNG("seed-beta")
        seq1 = [g1.next_uint64() for _ in range(10)]
        seq2 = [g2.next_uint64() for _ in range(10)]
        seq3 = [g3.next_uint64() for _ in range(10)]
        self.assertEqual(seq1, seq2)
        self.assertNotEqual(seq1, seq3)

    def test_44_synthesizer_formats_and_self_validation(self) -> None:
        schema = {
            "type": "object",
            "required": ["id", "email", "createdAt", "birthDate", "homepage", "ip", "host", "score", "count", "active", "role", "tags"],
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "email": {"type": "string", "format": "email"},
                "createdAt": {"type": "string", "format": "date-time"},
                "birthDate": {"type": "string", "format": "date"},
                "homepage": {"type": "string", "format": "uri"},
                "ip": {"type": "string", "format": "ipv4"},
                "host": {"type": "string", "format": "hostname"},
                "score": {"type": "number", "minimum": 10.5, "maximum": 99.5},
                "count": {"type": "integer", "minimum": 5, "maximum": 25},
                "active": {"type": "boolean"},
                "role": {"type": "string", "enum": ["admin", "auditor", "viewer"]},
                "tags": {"type": "array", "minItems": 2, "maxItems": 4, "items": {"type": "string", "minLength": 4, "maxLength": 10}},
            },
        }
        synth = mock_mod.DeterministicSchemaSynthesizer(seed="contract-44")
        p1 = synth.synthesize(schema, "ctx")
        p2 = synth.synthesize(schema, "ctx")
        self.assertEqual(p1, p2)
        validator = mock_mod.SchemaValidator()
        issues = validator.validate(p1, schema)
        self.assertEqual(issues, [])
        self.assertGreaterEqual(p1["count"], 5)
        self.assertLessEqual(p1["count"], 25)
        self.assertGreaterEqual(len(p1["tags"]), 2)
        self.assertLessEqual(len(p1["tags"]), 4)

    def test_45_synthesizer_prefers_explicit_examples_and_respects_flag(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "code": {"type": "string", "example": "FIXED-001"},
                "tier": {"type": "string", "examples": ["enterprise", "pro"]},
            },
        }
        s_pref = mock_mod.DeterministicSchemaSynthesizer(seed="s1", prefer_examples=True)
        out_pref = s_pref.synthesize(schema)
        self.assertEqual(out_pref, {"code": "FIXED-001", "tier": "enterprise"})

        s_gen = mock_mod.DeterministicSchemaSynthesizer(seed="s1", prefer_examples=False)
        out_gen = s_gen.synthesize(schema)
        self.assertNotEqual(out_gen["code"], "FIXED-001")

    def test_46_synthesizer_oneof_anyof_and_circular_safety(self) -> None:
        doc = {
            "components": {
                "schemas": {
                    "Node": {
                        "type": "object",
                        "properties": {
                            "label": {"type": "string"},
                            "next": {"$ref": "#/components/schemas/Node"},
                            "choice": {
                                "oneOf": [
                                    {"type": "object", "properties": {"a": {"type": "integer"}}},
                                    {"type": "object", "properties": {"b": {"type": "string"}}},
                                ]
                            },
                        },
                    }
                }
            }
        }
        resolved = diff_mod.JsonPointerResolver(doc).dereference(doc)
        synth = mock_mod.DeterministicSchemaSynthesizer(seed="circ-seed")
        val = synth.synthesize(resolved["components"]["schemas"]["Node"])
        self.assertIsInstance(val["label"], str)
        self.assertIsNone(val["next"])
        self.assertTrue("a" in val["choice"] or "b" in val["choice"])

    def test_47_static_route_takes_precedence_over_parameterized_route(self) -> None:
        spec = make_base_contract()
        spec["paths"]["/orders/summary"] = {
            "get": {
                "responses": {
                    "200": {
                        "description": "Summary",
                        "content": {"application/json": {"example": {"kind": "static-summary"}}},
                    }
                }
            }
        }
        router = mock_mod.ContractMockRouter(spec, seed="route-test")
        resp = router.handle_request(mock_mod.MockRequest(method="GET", path="/orders/summary"))
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.json(), {"kind": "static-summary"})
        self.assertEqual(resp.headers["X-OpenAPI-Mock-Route"], "/orders/summary")

    def test_48_router_404_rfc9457_problem_json(self) -> None:
        router = mock_mod.ContractMockRouter(make_base_contract())
        resp = router.handle_request(mock_mod.MockRequest(method="GET", path="/unknown/route"))
        self.assertEqual(resp.status, 404)
        self.assertIn("application/problem+json", resp.headers["Content-Type"])
        body = resp.json()
        self.assertEqual(body["status"], 404)
        self.assertEqual(body["instance"], "/unknown/route")

    def test_49_router_405_method_not_allowed_with_allow_header(self) -> None:
        router = mock_mod.ContractMockRouter(make_base_contract())
        resp = router.handle_request(mock_mod.MockRequest(method="PATCH", path="/orders"))
        self.assertEqual(resp.status, 405)
        self.assertIn("GET", resp.headers["Allow"])
        self.assertIn("POST", resp.headers["Allow"])
        self.assertIn("application/problem+json", resp.headers["Content-Type"])

    def test_50_router_400_missing_required_header_and_invalid_query_bounds(self) -> None:
        router = mock_mod.ContractMockRouter(make_base_contract())
        resp = router.handle_request(
            mock_mod.MockRequest(method="GET", path="/orders", query={"limit": ["500"]})
        )
        self.assertEqual(resp.status, 400)
        body = resp.json()
        codes = {e["code"] for e in body["errors"]}
        self.assertIn("missing_required_parameter", codes)
        self.assertIn("maximum", codes)

    def test_51_router_415_unsupported_media_type(self) -> None:
        router = mock_mod.ContractMockRouter(make_base_contract())
        resp = router.handle_request(
            mock_mod.MockRequest(
                method="POST",
                path="/orders",
                headers={"Content-Type": "text/plain"},
                body=b"hello",
            )
        )
        self.assertEqual(resp.status, 415)
        self.assertEqual(resp.json()["title"], "Unsupported Media Type")

    def test_52_router_400_missing_required_body_and_malformed_json(self) -> None:
        router = mock_mod.ContractMockRouter(make_base_contract())
        r_empty = router.handle_request(
            mock_mod.MockRequest(method="POST", path="/orders", headers={"Content-Type": "application/json"}, body=b"")
        )
        self.assertEqual(r_empty.status, 400)

        r_bad = router.handle_request(
            mock_mod.MockRequest(method="POST", path="/orders", headers={"Content-Type": "application/json"}, body=b"{bad json")
        )
        self.assertEqual(r_bad.status, 400)
        self.assertEqual(r_bad.json()["title"], "Malformed JSON Payload")

    def test_53_router_422_schema_validation_with_rfc9457_pointers(self) -> None:
        router = mock_mod.ContractMockRouter(make_base_contract())
        invalid_payload = json.dumps({"amount": -5, "currency": "BTC"}).encode("utf-8")
        resp = router.handle_request(
            mock_mod.MockRequest(
                method="POST",
                path="/orders",
                headers={"Content-Type": "application/json"},
                body=invalid_payload,
            )
        )
        self.assertEqual(resp.status, 422)
        body = resp.json()
        pointers = {e["pointer"] for e in body["errors"]}
        self.assertIn("$/customerId", pointers)
        self.assertIn("$/amount", pointers)
        self.assertIn("$/currency", pointers)

    def test_54_router_201_valid_post_produces_deterministic_order(self) -> None:
        spec = make_base_contract()
        r1 = mock_mod.ContractMockRouter(spec, seed="orders-seed-99")
        r2 = mock_mod.ContractMockRouter(spec, seed="orders-seed-99")
        valid_body = json.dumps(
            {
                "customerId": "550e8400-e29b-41d4-a716-446655440000",
                "amount": 250.75,
                "currency": "USD",
                "note": None,
            }
        ).encode("utf-8")
        req = mock_mod.MockRequest(
            method="POST",
            path="/orders",
            headers={"Content-Type": "application/json"},
            body=valid_body,
        )
        resp1 = r1.handle_request(req)
        resp2 = r2.handle_request(req)
        self.assertEqual(resp1.status, 201)
        self.assertEqual(resp1.body, resp2.body)
        # Generated response strictly validates against Order schema
        order_schema = r1.spec["components"]["schemas"]["Order"]
        self.assertEqual(mock_mod.SchemaValidator().validate(resp1.json(), order_schema), [])

    def test_55_router_injects_rfc8594_deprecation_and_sunset_headers(self) -> None:
        router = mock_mod.ContractMockRouter(make_base_contract())
        resp = router.handle_request(
            mock_mod.MockRequest(
                method="DELETE",
                path="/orders/550e8400-e29b-41d4-a716-446655440000",
            )
        )
        self.assertEqual(resp.status, 204)
        self.assertEqual(resp.body, b"")
        self.assertEqual(resp.headers["Deprecation"], "true")
        self.assertEqual(resp.headers["Sunset"], "Thu, 31 Dec 2026 23:59:59 GMT")

    def test_56_router_path_param_uuid_validation(self) -> None:
        router = mock_mod.ContractMockRouter(make_base_contract())
        bad_resp = router.handle_request(mock_mod.MockRequest(method="GET", path="/orders/not-a-uuid"))
        self.assertEqual(bad_resp.status, 400)
        self.assertEqual(bad_resp.json()["errors"][0]["code"], "format_uuid")

    def test_57_schema_validator_oneof_and_additional_properties(self) -> None:
        validator = mock_mod.SchemaValidator()
        schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "kind": {
                    "oneOf": [
                        {"type": "string", "const": "a"},
                        {"type": "string", "const": "b"},
                    ]
                }
            },
        }
        self.assertEqual(validator.validate({"kind": "a"}, schema), [])
        issues = validator.validate({"kind": "c", "extra": 1}, schema)
        codes = {i.code for i in issues}
        self.assertIn("one_of_mismatch", codes)
        self.assertIn("additional_property_forbidden", codes)

    def test_58_live_threading_http_server_end_to_end(self) -> None:
        router = mock_mod.ContractMockRouter(make_base_contract(), seed="http-e2e")
        server = mock_mod.create_mock_http_server(router, host="127.0.0.1", port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}/orders?limit=10"
            req = urllib.request.Request(url, headers={"X-Tenant-Id": "tenant-abc"})
            with urllib.request.urlopen(req, timeout=5) as res:
                self.assertEqual(res.status, 200)
                data = json.loads(res.read().decode("utf-8"))
                self.assertIn("items", data)
                self.assertGreaterEqual(len(data["items"]), 1)

            # Verify RFC 9457 error over HTTP
            bad_req = urllib.request.Request(f"http://127.0.0.1:{port}/orders")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req, timeout=5)
            try:
                self.assertEqual(ctx.exception.code, 400)
                err_body = json.loads(ctx.exception.read().decode("utf-8"))
                self.assertEqual(err_body["title"], "Invalid Request Parameters")
            finally:
                ctx.exception.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
