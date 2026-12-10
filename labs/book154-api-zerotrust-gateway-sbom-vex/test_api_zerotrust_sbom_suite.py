#!/usr/bin/env python3
"""Comprehensive unittest suite (112 tests) for Book154 zero-dependency auditing suite.

Covers:
  - Built-in indentation-aware YAML subset parser
  - OpenAPIZeroTrustAuditor (18 OWASP API Top 10 2023 rules, $ref, scoring, JSON/YAML)
  - KongGatewayAuditor (16 zero-trust rules, Global->Service->Route plugin inheritance)
  - SBOMVEXAuditor (CycloneDX 1.5, SPDX 2.3, NTIA, hashes, purl, graph, licenses, OpenVEX v0.2.0)
  - api_sbom_gate_cli (all 5 subcommands, OASIS SARIF 2.1.0 schema, CI exit codes 0/2/1)
"""

from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CODE_DIR = Path(__file__).resolve().parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import api_sbom_gate_cli as cli
from kong_gateway_auditor import (
    KongGatewayAuditor,
    load_kong_document,
)
from openapi_zerotrust_auditor import (
    OpenAPIZeroTrustAuditor,
    load_openapi_document,
    parse_yaml_subset,
)
from sbom_vex_auditor import (
    SBOMVEXAuditor,
    parse_openvex_dict,
    parse_purl,
    parse_sbom_dict,
)


# ---------------------------------------------------------------------------
# Reusable Hardened Baseline Fixtures
# ---------------------------------------------------------------------------


def make_secure_openapi() -> dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {"title": "Payments Core API", "version": "2.4.0"},
        "servers": [{"url": "https://api.payments.example.com/v2"}],
        "security": [{"oauth2": ["orders:read"]}],
        "components": {
            "securitySchemes": {
                "oauth2": {
                    "type": "oauth2",
                    "flows": {
                        "authorizationCode": {
                            "authorizationUrl": "https://idp.example.com/authorize",
                            "tokenUrl": "https://idp.example.com/token",
                            "scopes": {
                                "orders:read": "Read user orders",
                                "orders:write": "Create/update user orders",
                                "admin:write": "Administrative actions",
                            },
                        }
                    },
                }
            },
            "schemas": {
                "CreateOrderRequest": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "sku": {"type": "string", "maxLength": 64},
                        "quantity": {"type": "integer", "minimum": 1, "maximum": 100},
                        "tags": {
                            "type": "array",
                            "maxItems": 10,
                            "items": {"type": "string", "maxLength": 32},
                        },
                    },
                },
                "OrderResponse": {
                    "type": "object",
                    "properties": {
                        "orderId": {"type": "string", "format": "uuid"},
                        "status": {"type": "string", "enum": ["pending", "paid"]},
                    },
                },
            },
        },
        "paths": {
            "/v2/orders/{orderId}": {
                "get": {
                    "security": [{"oauth2": ["orders:read"]}],
                    "x-ownership-check": True,
                    "parameters": [
                        {
                            "name": "limit",
                            "in": "query",
                            "schema": {"type": "integer", "minimum": 1, "maximum": 100},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "headers": {"RateLimit-Limit": {"schema": {"type": "integer"}}},
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/OrderResponse"}
                                }
                            },
                        },
                        "429": {"description": "Too Many Requests"},
                    },
                },
                "post": {
                    "security": [{"oauth2": ["orders:write"]}],
                    "x-ownership-check": True,
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/CreateOrderRequest"}
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/OrderResponse"}
                                }
                            },
                        },
                        "429": {"description": "Too Many Requests"},
                    },
                },
            }
        },
    }


def make_secure_kong() -> dict[str, Any]:
    return {
        "_format_version": "3.0",
        "plugins": [
            {
                "name": "response-transformer",
                "enabled": True,
                "config": {
                    "add": {
                        "headers": [
                            "Strict-Transport-Security: max-age=63072000; includeSubDomains",
                            "X-Content-Type-Options: nosniff",
                            "Content-Security-Policy: default-src 'none'",
                        ]
                    }
                },
            },
            {
                "name": "rate-limiting",
                "enabled": True,
                "config": {"minute": 120, "policy": "redis"},
            },
            {
                "name": "request-size-limiting",
                "enabled": True,
                "config": {"allowed_payload_size": 5, "require_content_length": True},
            },
            {"name": "bot-detection", "enabled": True, "config": {}},
        ],
        "services": [
            {
                "name": "payments-svc",
                "protocol": "https",
                "host": "payments.internal.svc.cluster.local",
                "port": 8443,
                "tls_verify": True,
                "ca_certificates": ["ca-uuid-1111"],
                "client_certificate": {"id": "cert-uuid-2222"},
                "plugins": [
                    {
                        "name": "jwt",
                        "enabled": True,
                        "config": {
                            "claims_to_verify": ["exp", "nbf"],
                            "algorithm": "RS256",
                        },
                    }
                ],
                "routes": [
                    {
                        "name": "payments-v2-route",
                        "protocols": ["https"],
                        "paths": ["/v2/payments"],
                    }
                ],
            }
        ],
        "upstreams": [
            {
                "name": "payments-upstream",
                "targets": [{"target": "10.20.30.40:8443", "weight": 100}],
            }
        ],
        "consumers": [
            {
                "username": "partner-gateway",
                "jwt_secrets": [
                    {
                        "algorithm": "RS256",
                        "rsa_public_key": "-----BEGIN PUBLIC KEY-----\nMIIB...\n-----END PUBLIC KEY-----",
                    }
                ],
            }
        ],
    }


def make_compliant_cyclonedx() -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {
            "timestamp": "2026-05-01T12:00:00Z",
            "authors": [{"name": "Platform Security Engineering"}],
            "supplier": {"name": "Acme Cloud Corp"},
            "component": {
                "type": "application",
                "bom-ref": "pkg:oci/payments-api@2.4.0",
                "name": "payments-api",
                "version": "2.4.0",
                "purl": "pkg:oci/payments-api@2.4.0",
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:pypi/urllib3@2.2.2",
                "name": "urllib3",
                "version": "2.2.2",
                "supplier": {"name": "urllib3 contributors"},
                "purl": "pkg:pypi/urllib3@2.2.2",
                "licenses": [{"license": {"id": "MIT"}}],
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "a448b2f64d686155468037e1ace9f2d2199776e17f0a46610480d311f73e3472",
                    }
                ],
            },
            {
                "type": "library",
                "bom-ref": "pkg:pypi/cryptography@42.0.7",
                "name": "cryptography",
                "version": "42.0.7",
                "supplier": {"name": "PyCA"},
                "purl": "pkg:pypi/cryptography@42.0.7",
                "licenses": [{"expression": "Apache-2.0 OR BSD-3-Clause"}],
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": "b448b2f64d686155468037e1ace9f2d2199776e17f0a46610480d311f73e3473",
                    }
                ],
            },
        ],
        "dependencies": [
            {
                "ref": "pkg:oci/payments-api@2.4.0",
                "dependsOn": ["pkg:pypi/urllib3@2.2.2"],
            },
            {
                "ref": "pkg:pypi/urllib3@2.2.2",
                "dependsOn": ["pkg:pypi/cryptography@42.0.7"],
            },
        ],
    }


def make_compliant_spdx() -> dict[str, Any]:
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "gateway-edge-spdx",
        "documentNamespace": "https://example.com/spdx/gateway-edge-1",
        "creationInfo": {
            "created": "2026-05-01T12:00:00Z",
            "creators": ["Organization: Acme Cloud Corp", "Tool: syft-1.4.0"],
        },
        "documentDescribes": ["SPDXRef-App"],
        "packages": [
            {
                "SPDXID": "SPDXRef-App",
                "name": "gateway-edge",
                "versionInfo": "1.2.0",
                "supplier": "Organization: Acme Cloud Corp",
                "licenseConcluded": "Apache-2.0",
                "checksums": [{"algorithm": "SHA256", "checksumValue": "1" * 64}],
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:golang/github.com/acme/gateway-edge@1.2.0",
                    }
                ],
            },
            {
                "SPDXID": "SPDXRef-OpenSSL",
                "name": "openssl",
                "versionInfo": "3.2.1",
                "supplier": "Organization: OpenSSL Software Foundation",
                "licenseConcluded": "Apache-2.0",
                "checksums": [{"algorithm": "SHA256", "checksumValue": "2" * 64}],
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:generic/openssl@3.2.1",
                    }
                ],
            },
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-App",
            },
            {
                "spdxElementId": "SPDXRef-App",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-OpenSSL",
            },
        ],
    }


def make_base_openvex(statements: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex/2026-05-01-001",
        "author": "Acme PSIRT <psirt@example.com>",
        "timestamp": "2026-05-01T14:00:00Z",
        "version": 1,
        "statements": statements,
    }


# ---------------------------------------------------------------------------
# 1. Built-in YAML Subset Parser Tests (8 tests)
# ---------------------------------------------------------------------------


class TestYamlSubsetParser(unittest.TestCase):
    def test_01_nested_mappings_and_scalars(self) -> None:
        doc = parse_yaml_subset(
            """
            openapi: "3.1.0"
            info:
              title: Demo API
              version: 1.0.0
            enabled: true
            count: 42
            ratio: 3.14
            empty: null
            """
        )
        self.assertEqual(doc["openapi"], "3.1.0")
        self.assertEqual(doc["info"]["title"], "Demo API")
        self.assertIs(doc["enabled"], True)
        self.assertEqual(doc["count"], 42)
        self.assertAlmostEqual(doc["ratio"], 3.14)
        self.assertIsNone(doc["empty"])

    def test_02_lists_of_dicts_and_scalars(self) -> None:
        doc = parse_yaml_subset(
            """
            servers:
              - url: https://api.example.com
                description: prod
              - url: https://staging.example.com
            tags:
              - payments
              - core
            """
        )
        self.assertEqual(len(doc["servers"]), 2)
        self.assertEqual(doc["servers"][0]["description"], "prod")
        self.assertEqual(doc["tags"], ["payments", "core"])

    def test_03_inline_flow_lists_and_dicts(self) -> None:
        doc = parse_yaml_subset(
            """
            security: []
            protocols: [https, grpcs]
            meta: {env: prod, strict: true, retries: 3}
            empty_obj: {}
            """
        )
        self.assertEqual(doc["security"], [])
        self.assertEqual(doc["protocols"], ["https", "grpcs"])
        self.assertEqual(doc["meta"], {"env": "prod", "strict": True, "retries": 3})
        self.assertEqual(doc["empty_obj"], {})

    def test_04_comments_and_hash_inside_quotes(self) -> None:
        doc = parse_yaml_subset(
            """
            # Leading comment
            ref: "#/components/schemas/User" # trailing comment
            note: 'keep # hash inside single quotes'
            """
        )
        self.assertEqual(doc["ref"], "#/components/schemas/User")
        self.assertEqual(doc["note"], "keep # hash inside single quotes")

    def test_05_block_scalar_literal_and_folded(self) -> None:
        doc = parse_yaml_subset(
            """
            literal: |
              line one
              line two
            folded: >
              hello
              world
            """
        )
        self.assertEqual(doc["literal"], "line one\nline two")
        self.assertEqual(doc["folded"], "hello world")

    def test_06_tab_indentation_rejected(self) -> None:
        with self.assertRaises(ValueError):
            parse_yaml_subset("root:\n\tchild: 1\n")

    def test_07_empty_yaml_returns_empty_dict(self) -> None:
        self.assertEqual(parse_yaml_subset("   \n# only comment\n"), {})

    def test_08_nested_list_inside_sequence_item(self) -> None:
        doc = parse_yaml_subset(
            """
            services:
              - name: svc-a
                routes:
                  - name: route-a
                    protocols:
                      - https
            """
        )
        self.assertEqual(doc["services"][0]["routes"][0]["protocols"], ["https"])


# ---------------------------------------------------------------------------
# 2. OpenAPI Zero-Trust Auditor Tests (32 tests)
# ---------------------------------------------------------------------------


class TestOpenAPIZeroTrustAuditor(unittest.TestCase):
    def test_09_secure_baseline_scores_100_grade_a(self) -> None:
        report = OpenAPIZeroTrustAuditor().audit(make_secure_openapi())
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")
        self.assertEqual(report.endpoints_scanned, 2)

    def test_10_yaml_openapi_loading_and_auditing(self) -> None:
        yaml_spec = """
openapi: "3.1.0"
info:
  title: YAML API
  version: "1.0"
servers:
  - url: http://insecure.example.com
paths:
  /users/{id}:
    get:
      security: []
      responses:
        "200":
          description: ok
"""
        spec = load_openapi_document(yaml_spec)
        report = OpenAPIZeroTrustAuditor().audit(spec)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("OAPI-001", rule_ids)
        self.assertIn("OAPI-002", rule_ids)
        self.assertIn("OAPI-003", rule_ids)

    def test_11_invalid_or_empty_openapi_raises(self) -> None:
        with self.assertRaises(ValueError):
            load_openapi_document("   ")
        with self.assertRaises(ValueError):
            load_openapi_document('{"hello": "world"}')

    def test_12_oapi001_cleartext_http_server(self) -> None:
        spec = make_secure_openapi()
        spec["servers"] = [{"url": "http://api.payments.example.com"}]
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-001" and f.severity == "HIGH" for f in report.findings))

    def test_13_oapi001_missing_servers_flagged(self) -> None:
        spec = make_secure_openapi()
        del spec["servers"]
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-001" for f in report.findings))

    def test_14_oapi001_localhost_http_exemption(self) -> None:
        spec = make_secure_openapi()
        spec["servers"] = [{"url": "http://localhost:8080"}]
        strict_rep = OpenAPIZeroTrustAuditor(allow_localhost_http=False).audit(spec)
        dev_rep = OpenAPIZeroTrustAuditor(allow_localhost_http=True).audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-001" for f in strict_rep.findings))
        self.assertFalse(any(f.rule_id == "OAPI-001" for f in dev_rep.findings))

    def test_15_oapi002_missing_security_critical(self) -> None:
        spec = make_secure_openapi()
        del spec["security"]
        del spec["paths"]["/v2/orders/{orderId}"]["get"]["security"]
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-002" and f.severity == "CRITICAL" for f in report.findings))

    def test_16_oapi002_explicit_empty_security_override(self) -> None:
        spec = make_secure_openapi()
        spec["paths"]["/v2/orders/{orderId}"]["get"]["security"] = []
        report = OpenAPIZeroTrustAuditor().audit(spec)
        f002 = [f for f in report.findings if f.rule_id == "OAPI-002"]
        self.assertEqual(len(f002), 1)
        self.assertTrue(f002[0].evidence["explicit_empty"])

    def test_17_oapi002_health_endpoint_exempt(self) -> None:
        spec = make_secure_openapi()
        spec["paths"]["/healthz"] = {
            "get": {
                "security": [],
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    }
                },
            }
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertFalse(any(f.path == "/healthz" for f in report.findings))

    def test_18_oapi003_bola_path_param_detected(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["securitySchemes"]["bearerAuth"] = {"type": "http", "scheme": "bearer"}
        spec["paths"]["/v2/users/{id}"] = {
            "get": {
                "security": [{"bearerAuth": []}],
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    },
                    "429": {"description": "RL"},
                },
            }
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-003" and f.path == "/v2/users/{id}" for f in report.findings))

    def test_19_oapi003_bola_cleared_by_ownership_extension(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["securitySchemes"]["bearerAuth"] = {"type": "http", "scheme": "bearer"}
        spec["paths"]["/v2/users/{id}"] = {
            "get": {
                "security": [{"bearerAuth": []}],
                "x-ownership-check": True,
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    },
                    "429": {"description": "RL"},
                },
            }
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertFalse(any(f.rule_id == "OAPI-003" for f in report.findings))

    def test_20_oapi004_http_basic_auth_flagged(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["securitySchemes"]["legacyBasic"] = {"type": "http", "scheme": "basic"}
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-004" for f in report.findings))

    def test_21_oapi004_query_apikey_flagged(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["securitySchemes"]["queryKey"] = {
            "type": "apiKey",
            "in": "query",
            "name": "api_key",
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-004" and "query" in f.message for f in report.findings))

    def test_22_oapi004_cookie_apikey_flagged(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["securitySchemes"]["cookieKey"] = {
            "type": "apiKey",
            "in": "cookie",
            "name": "sid",
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-004" and "cookie" in f.message for f in report.findings))

    def test_23_oapi005_oauth2_legacy_flows_and_empty_scopes(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["securitySchemes"]["badOAuth"] = {
            "type": "oauth2",
            "flows": {
                "implicit": {"authorizationUrl": "https://idp.example.com/auth", "scopes": {}},
                "password": {"tokenUrl": "https://idp.example.com/tok", "scopes": {}},
            },
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        f005 = [f for f in report.findings if f.rule_id == "OAPI-005"]
        self.assertGreaterEqual(len(f005), 3)

    def test_24_oapi005_operation_oauth2_missing_scopes(self) -> None:
        spec = make_secure_openapi()
        spec["paths"]["/v2/orders/{orderId}"]["get"]["security"] = [{"oauth2": []}]
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-005" and f.method == "get" for f in report.findings))

    def test_25_oapi006_mass_assignment_missing_additional_properties(self) -> None:
        spec = make_secure_openapi()
        del spec["components"]["schemas"]["CreateOrderRequest"]["additionalProperties"]
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-006" for f in report.findings))

    def test_26_oapi007_mass_assignment_privileged_field_writable(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["schemas"]["CreateOrderRequest"]["properties"]["isAdmin"] = {
            "type": "boolean"
        }
        spec["components"]["schemas"]["CreateOrderRequest"]["properties"]["role"] = {
            "type": "string",
            "maxLength": 20,
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        f007 = [f for f in report.findings if f.rule_id == "OAPI-007"]
        self.assertEqual(len(f007), 2)
        self.assertTrue(all(f.severity == "CRITICAL" for f in f007))

    def test_27_oapi007_readonly_privileged_field_allowed(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["schemas"]["CreateOrderRequest"]["properties"]["role"] = {
            "type": "string",
            "maxLength": 20,
            "readOnly": True,
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertFalse(any(f.rule_id == "OAPI-007" for f in report.findings))

    def test_28_oapi008_missing_response_schema(self) -> None:
        spec = make_secure_openapi()
        spec["paths"]["/v2/orders/{orderId}"]["get"]["responses"]["200"] = {"description": "OK"}
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-008" for f in report.findings))

    def test_29_oapi009_sensitive_response_fields_detected_nested(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["schemas"]["OrderResponse"]["properties"]["user"] = {
            "type": "object",
            "properties": {
                "passwordHash": {"type": "string"},
                "ssn": {"type": "string"},
            },
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        f009 = [f for f in report.findings if f.rule_id == "OAPI-009"]
        self.assertGreaterEqual(len(f009), 2)
        self.assertTrue(all(f.severity == "CRITICAL" for f in f009))

    def test_30_oapi009_writeonly_sensitive_field_exempt(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["schemas"]["OrderResponse"]["properties"]["password"] = {
            "type": "string",
            "writeOnly": True,
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertFalse(any(f.rule_id == "OAPI-009" for f in report.findings))

    def test_31_oapi010_unbounded_and_excessive_pagination(self) -> None:
        spec = make_secure_openapi()
        spec["paths"]["/v2/orders/{orderId}"]["get"]["parameters"] = [
            {"name": "limit", "in": "query", "schema": {"type": "integer"}},
            {"name": "pageSize", "in": "query", "schema": {"type": "integer", "maximum": 5000}},
        ]
        report = OpenAPIZeroTrustAuditor().audit(spec)
        f010 = [f for f in report.findings if f.rule_id == "OAPI-010"]
        self.assertEqual(len(f010), 2)

    def test_32_oapi011_missing_rate_limit_contract(self) -> None:
        spec = make_secure_openapi()
        del spec["paths"]["/v2/orders/{orderId}"]["get"]["responses"]["429"]
        del spec["paths"]["/v2/orders/{orderId}"]["get"]["responses"]["200"]["headers"]
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-011" and f.method == "get" for f in report.findings))

    def test_33_oapi012_unbounded_string_and_array(self) -> None:
        spec = make_secure_openapi()
        del spec["components"]["schemas"]["CreateOrderRequest"]["properties"]["sku"]["maxLength"]
        del spec["components"]["schemas"]["CreateOrderRequest"]["properties"]["tags"]["maxItems"]
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-012" for f in report.findings))

    def test_34_oapi013_ssrf_query_and_body_detected_and_mitigated(self) -> None:
        spec = make_secure_openapi()
        spec["paths"]["/v2/orders/{orderId}"]["get"]["parameters"].append(
            {"name": "callbackUrl", "in": "query", "schema": {"type": "string"}}
        )
        spec["components"]["schemas"]["CreateOrderRequest"]["properties"]["webhookUrl"] = {
            "type": "string",
            "maxLength": 256,
        }
        rep_bad = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertEqual(len([f for f in rep_bad.findings if f.rule_id == "OAPI-013"]), 2)

        spec["paths"]["/v2/orders/{orderId}"]["get"]["parameters"][-1]["schema"]["pattern"] = (
            "^https://hooks\\.example\\.com/"
        )
        spec["components"]["schemas"]["CreateOrderRequest"]["properties"]["webhookUrl"][
            "x-ssrf-allowlist"
        ] = ["hooks.example.com"]
        rep_ok = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertFalse(any(f.rule_id == "OAPI-013" for f in rep_ok.findings))

    def test_35_oapi014_bfla_admin_route(self) -> None:
        spec = make_secure_openapi()
        spec["paths"]["/v2/admin/users"] = {
            "delete": {
                "security": [{"oauth2": ["orders:read"]}],
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    },
                    "429": {"description": "RL"},
                },
            }
        }
        rep_bad = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-014" for f in rep_bad.findings))

        spec["paths"]["/v2/admin/users"]["delete"]["security"] = [{"oauth2": ["admin:write"]}]
        rep_ok = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertFalse(any(f.rule_id == "OAPI-014" for f in rep_ok.findings))

    def test_36_oapi015_deprecated_and_legacy_version(self) -> None:
        spec = make_secure_openapi()
        spec["paths"]["/v0/orders"] = {
            "get": {
                "deprecated": True,
                "security": [{"oauth2": ["orders:read"]}],
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    },
                    "429": {"description": "RL"},
                },
            }
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertEqual(len([f for f in report.findings if f.rule_id == "OAPI-015"]), 2)

    def test_37_oapi016_shadow_debug_endpoints(self) -> None:
        spec = make_secure_openapi()
        spec["paths"]["/actuator/env"] = {
            "get": {
                "security": [{"oauth2": ["orders:read"]}],
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    },
                    "429": {"description": "RL"},
                },
            }
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-016" and f.severity == "CRITICAL" for f in report.findings))

    def test_38_oapi017_permissive_content_type(self) -> None:
        spec = make_secure_openapi()
        spec["paths"]["/v2/orders/{orderId}"]["post"]["requestBody"]["content"] = {
            "*/*": {"schema": {"$ref": "#/components/schemas/CreateOrderRequest"}}
        }
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-017" for f in report.findings))

    def test_39_oapi018_unsigned_vs_signed_webhook(self) -> None:
        spec = make_secure_openapi()
        spec["webhooks"] = {"orderPaid": {"post": {"responses": {"200": {"description": "ok"}}}}}
        rep_bad = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertTrue(any(f.rule_id == "OAPI-018" for f in rep_bad.findings))

        spec["webhooks"]["orderPaid"]["post"]["parameters"] = [
            {"name": "X-Signature-256", "in": "header", "required": True}
        ]
        rep_ok = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertFalse(any(f.rule_id == "OAPI-018" for f in rep_ok.findings))

    def test_40_circular_ref_safe_and_markdown_export(self) -> None:
        spec = make_secure_openapi()
        spec["components"]["schemas"]["Node"] = {
            "type": "object",
            "properties": {"next": {"$ref": "#/components/schemas/Node"}},
        }
        spec["paths"]["/v2/orders/{orderId}"]["get"]["responses"]["200"]["content"][
            "application/json"
        ]["schema"] = {"$ref": "#/components/schemas/Node"}
        report = OpenAPIZeroTrustAuditor().audit(spec)
        self.assertIn("Payments Core API", report.to_markdown())
        self.assertEqual(report.to_dict()["engine"], "openapi_zerotrust_auditor")


# ---------------------------------------------------------------------------
# 3. Kong Gateway Auditor Tests (28 tests)
# ---------------------------------------------------------------------------


class TestKongGatewayAuditor(unittest.TestCase):
    def test_41_hardened_kong_baseline_scores_100_grade_a(self) -> None:
        report = KongGatewayAuditor(require_upstream_mtls=True).audit(make_secure_kong())
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")

    def test_42_yaml_kong_deck_parsing(self) -> None:
        yaml_cfg = """
_format_version: "3.0"
services:
  - name: insecure-svc
    protocol: http
    host: 169.254.169.254
    port: 80
    routes:
      - name: public-route
        protocols: [http, https]
        paths: ["/v1/data"]
"""
        doc = load_kong_document(yaml_cfg)
        report = KongGatewayAuditor().audit(doc)
        rids = {f.rule_id for f in report.findings}
        self.assertIn("KONG-001", rids)
        self.assertIn("KONG-002", rids)
        self.assertIn("KONG-008", rids)
        self.assertIn("KONG-009", rids)

    def test_43_invalid_kong_doc_raises(self) -> None:
        with self.assertRaises(ValueError):
            load_kong_document("")
        with self.assertRaises(ValueError):
            load_kong_document('{"unrelated": true}')

    def test_44_plugin_inheritance_route_disable_breaks_auth(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["routes"][0]["plugins"] = [{"name": "jwt", "enabled": False}]
        report = KongGatewayAuditor().audit(cfg)
        self.assertNotIn("jwt", report.effective_route_plugins["payments-v2-route"])
        self.assertTrue(any(f.rule_id == "KONG-002" and f.severity == "CRITICAL" for f in report.findings))

    def test_45_plugin_inheritance_top_level_scoped_plugins(self) -> None:
        cfg = make_secure_kong()
        # Move jwt from inline service plugin to top-level service-scoped plugin
        jwt_plg = cfg["services"][0]["plugins"].pop()
        jwt_plg["service"] = "payments-svc"
        cfg["plugins"].append(jwt_plg)
        report = KongGatewayAuditor().audit(cfg)
        self.assertIn("jwt", report.effective_route_plugins["payments-v2-route"])
        self.assertEqual(report.findings, [])

    def test_46_kong001_http_and_ws_protocols_flagged(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["routes"][0]["protocols"] = ["http", "ws"]
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-001" for f in report.findings))

    def test_47_kong002_missing_auth_plugin(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["plugins"] = []
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-002" and f.severity == "CRITICAL" for f in report.findings))

    def test_48_kong002_weak_key_auth_only_warning(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["plugins"] = [{"name": "key-auth", "enabled": True}]
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-002" and f.severity == "MEDIUM" for f in report.findings))

    def test_49_kong003_jwt_missing_exp_and_anonymous_fallback(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["plugins"] = [
            {
                "name": "jwt",
                "enabled": True,
                "config": {"claims_to_verify": [], "anonymous": "anon-user", "algorithm": "HS256"},
            }
        ]
        report = KongGatewayAuditor().audit(cfg)
        f003 = [f for f in report.findings if f.rule_id == "KONG-003"]
        self.assertEqual(len(f003), 3)

    def test_50_kong003_jwt_algorithm_none_critical(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["plugins"][0]["config"]["algorithm"] = "none"
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-003" and f.severity == "CRITICAL" for f in report.findings))

    def test_51_kong004_cors_wildcard_with_credentials_critical(self) -> None:
        cfg = make_secure_kong()
        cfg["plugins"].append(
            {
                "name": "cors",
                "enabled": True,
                "config": {"origins": ["*"], "credentials": True},
            }
        )
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-004" and f.severity == "CRITICAL" for f in report.findings))

    def test_52_kong004_cors_explicit_origin_with_credentials_safe(self) -> None:
        cfg = make_secure_kong()
        cfg["plugins"].append(
            {
                "name": "cors",
                "enabled": True,
                "config": {"origins": ["https://app.example.com"], "credentials": True},
            }
        )
        report = KongGatewayAuditor().audit(cfg)
        self.assertFalse(any(f.rule_id == "KONG-004" for f in report.findings))

    def test_53_kong005_missing_rate_limiting(self) -> None:
        cfg = make_secure_kong()
        cfg["plugins"] = [p for p in cfg["plugins"] if p["name"] != "rate-limiting"]
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-005" for f in report.findings))

    def test_54_kong006_missing_and_excessive_request_size_limit(self) -> None:
        cfg = make_secure_kong()
        cfg["plugins"] = [p for p in cfg["plugins"] if p["name"] != "request-size-limiting"]
        rep_missing = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-006" for f in rep_missing.findings))

        cfg2 = make_secure_kong()
        for p in cfg2["plugins"]:
            if p["name"] == "request-size-limiting":
                p["config"]["allowed_payload_size"] = 250
        rep_big = KongGatewayAuditor(max_payload_mb=50).audit(cfg2)
        self.assertTrue(any(f.rule_id == "KONG-006" for f in rep_big.findings))

    def test_55_kong007_missing_bot_detection_or_ip_restriction(self) -> None:
        cfg = make_secure_kong()
        cfg["plugins"] = [p for p in cfg["plugins"] if p["name"] != "bot-detection"]
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-007" for f in report.findings))

    def test_56_kong008_ssrf_metadata_on_service(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["host"] = "169.254.169.254"
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-008" and f.severity == "CRITICAL" for f in report.findings))

    def test_57_kong008_ssrf_metadata_on_upstream_target(self) -> None:
        cfg = make_secure_kong()
        cfg["upstreams"][0]["targets"].append({"target": "metadata.google.internal:80"})
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-008" and f.resource_type == "upstream" for f in report.findings))

    def test_58_kong008_loopback_upstream_toggle(self) -> None:
        cfg = make_secure_kong()
        cfg["upstreams"][0]["targets"].append({"target": "127.0.0.1:9000"})
        rep_block = KongGatewayAuditor(block_loopback_upstreams=True).audit(cfg)
        rep_allow = KongGatewayAuditor(block_loopback_upstreams=False).audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-008" for f in rep_block.findings))
        self.assertFalse(any(f.rule_id == "KONG-008" for f in rep_allow.findings))

    def test_59_kong009_cleartext_upstream_service_url(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["url"] = "http://backend.internal:8080"
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-009" for f in report.findings))

    def test_60_kong010_tls_verify_false_and_missing_ca(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["tls_verify"] = False
        rep1 = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-010" and f.severity == "HIGH" for f in rep1.findings))

        cfg2 = make_secure_kong()
        cfg2["services"][0]["ca_certificates"] = []
        rep2 = KongGatewayAuditor().audit(cfg2)
        self.assertTrue(any(f.rule_id == "KONG-010" and f.severity == "MEDIUM" for f in rep2.findings))

    def test_61_kong010_upstream_mtls_requirement(self) -> None:
        cfg = make_secure_kong()
        del cfg["services"][0]["client_certificate"]
        rep_req = KongGatewayAuditor(require_upstream_mtls=True).audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-010" for f in rep_req.findings))

    def test_62_kong011_missing_security_response_headers(self) -> None:
        cfg = make_secure_kong()
        cfg["plugins"] = [p for p in cfg["plugins"] if p["name"] != "response-transformer"]
        report = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-011" and f.severity == "HIGH" for f in report.findings))

    def test_63_kong012_admin_api_exposed_service_route_upstream(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["port"] = 8001
        cfg["services"][0]["routes"][0]["paths"] = ["/admin-api"]
        cfg["upstreams"][0]["targets"].append({"target": "kong-admin.internal:8444"})
        report = KongGatewayAuditor().audit(cfg)
        f012 = [f for f in report.findings if f.rule_id == "KONG-012"]
        self.assertEqual(len(f012), 3)

    def test_64_kong013_logging_sensitive_headers_unredacted_vs_redacted(self) -> None:
        cfg = make_secure_kong()
        cfg["plugins"].append(
            {
                "name": "http-log",
                "enabled": True,
                "config": {
                    "http_endpoint": "https://siem.example.com/logs",
                    "headers": {"X-Log-Fields": "Authorization,Cookie"},
                },
            }
        )
        rep_bad = KongGatewayAuditor().audit(cfg)
        self.assertTrue(any(f.rule_id == "KONG-013" for f in rep_bad.findings))

        cfg["plugins"][-1]["config"]["custom_fields_by_lua"] = {
            "request.headers.authorization": "return '[REDACTED]'"
        }
        rep_ok = KongGatewayAuditor().audit(cfg)
        self.assertFalse(any(f.rule_id == "KONG-013" for f in rep_ok.findings))

    def test_65_kong014_catchall_route_and_preserve_host(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["protocol"] = "http"
        cfg["services"][0]["plugins"] = []
        cfg["services"][0]["routes"][0]["paths"] = ["/"]
        cfg["services"][0]["routes"][0]["preserve_host"] = True
        report = KongGatewayAuditor().audit(cfg)
        f014 = [f for f in report.findings if f.rule_id == "KONG-014"]
        self.assertEqual(len(f014), 2)

    def test_66_kong015_mtls_auth_weak_config(self) -> None:
        cfg = make_secure_kong()
        cfg["services"][0]["plugins"] = [
            {
                "name": "mtls-auth",
                "enabled": True,
                "config": {"revocation_check_mode": "SKIP", "ca_certificates": []},
            }
        ]
        report = KongGatewayAuditor().audit(cfg)
        f015 = [f for f in report.findings if f.rule_id == "KONG-015"]
        self.assertEqual(len(f015), 2)

    def test_67_kong016_weak_consumer_credentials(self) -> None:
        cfg = make_secure_kong()
        cfg["consumers"] = [
            {
                "username": "weak-app",
                "jwt_secrets": [{"algorithm": "HS256", "secret": "secret"}],
                "basicauth_credentials": [{"username": "u", "password": "p"}],
                "keyauth_credentials": [{"key": "admin123"}],
            }
        ]
        report = KongGatewayAuditor().audit(cfg)
        f016 = [f for f in report.findings if f.rule_id == "KONG-016"]
        self.assertEqual(len(f016), 3)

    def test_68_kong_report_dict_and_markdown(self) -> None:
        report = KongGatewayAuditor().audit(make_secure_kong())
        md = report.to_markdown()
        self.assertIn("Kong Gateway Zero-Trust Audit Report", md)
        self.assertEqual(report.to_dict()["engine"], "kong_gateway_auditor")


# ---------------------------------------------------------------------------
# 4. SBOM & OpenVEX Auditor Tests (30 tests)
# ---------------------------------------------------------------------------


class TestSBOMVEXAuditor(unittest.TestCase):
    def test_69_purl_parser_pypi_and_canonical(self) -> None:
        p = parse_purl("pkg:pypi/urllib3@2.2.2?repository_url=https://pypi.org/simple#lib/core")
        self.assertEqual(p.pkg_type, "pypi")
        self.assertIsNone(p.namespace)
        self.assertEqual(p.name, "urllib3")
        self.assertEqual(p.version, "2.2.2")
        self.assertEqual(p.qualifiers["repository_url"], "https://pypi.org/simple")
        self.assertEqual(p.subpath, "lib/core")
        self.assertEqual(p.canonical_no_qualifiers(), "pkg:pypi/urllib3@2.2.2")

    def test_70_purl_parser_scoped_npm_and_maven(self) -> None:
        npm = parse_purl("pkg:npm/%40angular/core@17.3.0")
        self.assertEqual(npm.namespace, "@angular")
        self.assertEqual(npm.name, "core")
        self.assertEqual(npm.version, "17.3.0")

        mvn = parse_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.23.1")
        self.assertEqual(mvn.namespace, "org.apache.logging.log4j")
        self.assertEqual(mvn.name, "log4j-core")

    def test_71_purl_parser_invalid_inputs_raise(self) -> None:
        for bad in ("http://example.com", "pkg:pypi", "pkg:123bad/name@1.0", "pkg:pypi/"):
            with self.assertRaises(ValueError):
                parse_purl(bad)

    def test_72_cyclonedx_15_compliant_passes_ntia_score_100(self) -> None:
        sbom = parse_sbom_dict(make_compliant_cyclonedx())
        report = SBOMVEXAuditor().audit(sbom)
        self.assertTrue(report.ntia_compliant)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")
        self.assertEqual(report.graph_stats["direct_dependencies"], 1)
        self.assertEqual(report.graph_stats["transitive_dependencies"], 1)
        self.assertEqual(report.graph_stats["max_depth"], 2)

    def test_73_spdx_23_compliant_passes_ntia_score_100(self) -> None:
        sbom = parse_sbom_dict(make_compliant_spdx())
        report = SBOMVEXAuditor().audit(sbom)
        self.assertEqual(report.sbom_format, "SPDX")
        self.assertTrue(report.ntia_compliant)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 100)

    def test_74_unsupported_sbom_format_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_sbom_dict({"format": "custom-bom"})

    def test_75_ntia_missing_author_and_timestamp(self) -> None:
        cdx = make_compliant_cyclonedx()
        cdx["metadata"]["authors"] = []
        cdx["metadata"]["timestamp"] = "not-a-timestamp"
        report = SBOMVEXAuditor().audit(parse_sbom_dict(cdx))
        self.assertFalse(report.ntia_compliant)
        self.assertFalse(report.ntia_checks["author_of_sbom_data"])
        self.assertFalse(report.ntia_checks["timestamp"])
        self.assertTrue(any(f.rule_id == "SBOM-NTIA-001" for f in report.findings))

    def test_76_ntia_missing_supplier_version_and_dependencies(self) -> None:
        cdx = make_compliant_cyclonedx()
        del cdx["metadata"]["supplier"]
        cdx["components"][0]["supplier"] = {}
        cdx["components"][0]["version"] = ""
        cdx["dependencies"] = []
        report = SBOMVEXAuditor().audit(parse_sbom_dict(cdx))
        self.assertFalse(report.ntia_checks["supplier_name"])
        self.assertFalse(report.ntia_checks["component_version"])
        self.assertFalse(report.ntia_checks["dependency_relationship"])

    def test_77_malformed_and_missing_purl_flagged(self) -> None:
        cdx = make_compliant_cyclonedx()
        cdx["components"][0]["purl"] = "not-a-purl"
        del cdx["components"][1]["purl"]
        report = SBOMVEXAuditor().audit(parse_sbom_dict(cdx))
        rids = {f.rule_id for f in report.findings}
        self.assertIn("SBOM-PURL-001", rids)
        self.assertIn("SBOM-PURL-002", rids)

    def test_78_missing_hash_and_weak_hash_flagged(self) -> None:
        cdx = make_compliant_cyclonedx()
        cdx["components"][0]["hashes"] = []
        cdx["components"][1]["hashes"] = [{"alg": "MD5", "content": "d41d8cd98f00b204e9800998ecf8427e"}]
        report = SBOMVEXAuditor().audit(parse_sbom_dict(cdx))
        rids = {f.rule_id for f in report.findings}
        self.assertIn("SBOM-HASH-001", rids)
        self.assertIn("SBOM-HASH-002", rids)

    def test_79_license_missing_prohibited_and_weak_copyleft(self) -> None:
        cdx = make_compliant_cyclonedx()
        cdx["components"][0]["licenses"] = []
        cdx["components"][1]["licenses"] = [{"license": {"id": "AGPL-3.0-only"}}]
        cdx["components"].append(
            {
                "type": "library",
                "bom-ref": "pkg:pypi/certifi@2024.2.2",
                "name": "certifi",
                "version": "2024.2.2",
                "supplier": {"name": "Certifi"},
                "purl": "pkg:pypi/certifi@2024.2.2",
                "licenses": [{"license": {"id": "MPL-2.0"}}],
                "hashes": [{"alg": "SHA-256", "content": "3" * 64}],
            }
        )
        cdx["dependencies"][0]["dependsOn"].append("pkg:pypi/certifi@2024.2.2")
        report = SBOMVEXAuditor().audit(parse_sbom_dict(cdx))
        rids = {f.rule_id for f in report.findings}
        self.assertIn("SBOM-LIC-001", rids)
        self.assertIn("SBOM-LIC-002", rids)
        self.assertIn("SBOM-LIC-003", rids)

    def test_80_dual_license_or_permissive_branch_allowed(self) -> None:
        cdx = make_compliant_cyclonedx()
        cdx["components"][0]["licenses"] = [{"expression": "GPL-3.0-only OR MIT"}]
        report = SBOMVEXAuditor().audit(parse_sbom_dict(cdx))
        self.assertFalse(any(f.rule_id == "SBOM-LIC-002" for f in report.findings))

    def test_81_dual_license_and_prohibited_blocked(self) -> None:
        cdx = make_compliant_cyclonedx()
        cdx["components"][0]["licenses"] = [{"expression": "MIT AND SSPL-1.0"}]
        report = SBOMVEXAuditor().audit(parse_sbom_dict(cdx))
        self.assertTrue(any(f.rule_id == "SBOM-LIC-002" for f in report.findings))

    def test_82_dependency_graph_cycle_detection(self) -> None:
        cdx = make_compliant_cyclonedx()
        cdx["dependencies"].append(
            {
                "ref": "pkg:pypi/cryptography@42.0.7",
                "dependsOn": ["pkg:pypi/urllib3@2.2.2"],
            }
        )
        report = SBOMVEXAuditor().audit(parse_sbom_dict(cdx))
        self.assertGreaterEqual(report.graph_stats["cycle_count"], 1)
        self.assertTrue(any(f.rule_id == "SBOM-GRAPH-001" for f in report.findings))

    def test_83_dependency_graph_orphan_detection(self) -> None:
        cdx = make_compliant_cyclonedx()
        cdx["components"].append(
            {
                "type": "library",
                "bom-ref": "pkg:pypi/orphan-lib@1.0.0",
                "name": "orphan-lib",
                "version": "1.0.0",
                "supplier": {"name": "Orphan"},
                "purl": "pkg:pypi/orphan-lib@1.0.0",
                "licenses": [{"license": {"id": "MIT"}}],
                "hashes": [{"alg": "SHA-256", "content": "4" * 64}],
            }
        )
        report = SBOMVEXAuditor().audit(parse_sbom_dict(cdx))
        self.assertEqual(report.graph_stats["orphan_count"], 1)
        self.assertTrue(any(f.rule_id == "SBOM-GRAPH-002" for f in report.findings))

    def test_84_openvex_invalid_context_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_openvex_dict({"@context": "https://invalid.example.com/v1"})

    def test_85_openvex_missing_author_flagged(self) -> None:
        vex_doc = make_base_openvex([])
        vex_doc["author"] = ""
        report = SBOMVEXAuditor().audit(
            parse_sbom_dict(make_compliant_cyclonedx()),
            vex=parse_openvex_dict(vex_doc),
        )
        self.assertTrue(any(f.rule_id == "SBOM-VEX-000" for f in report.findings))

    def test_86_openvex_affected_blocks_critical(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-10001"},
                        "products": [
                            {
                                "@id": "pkg:oci/payments-api@2.4.0",
                                "subcomponents": [{"@id": "pkg:pypi/urllib3@2.2.2"}],
                            }
                        ],
                        "status": "affected",
                        "action_statement": "Upgrade urllib3 to 2.2.3 immediately.",
                    }
                ]
            )
        )
        report = SBOMVEXAuditor().audit(parse_sbom_dict(make_compliant_cyclonedx()), vex=vex)
        self.assertEqual(report.vex_summary["affected"], 1)
        self.assertTrue(any(f.rule_id == "SBOM-VEX-001" and f.severity == "CRITICAL" for f in report.findings))

    def test_87_openvex_not_affected_valid_justification_suppresses_cve(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-20002"},
                        "products": [
                            {
                                "@id": "pkg:oci/payments-api@2.4.0",
                                "subcomponents": [{"@id": "pkg:pypi/urllib3@2.2.2"}],
                            }
                        ],
                        "status": "not_affected",
                        "justification": "vulnerable_code_not_in_execute_path",
                        "impact_statement": "Proxy pool feature is never invoked by payments-api.",
                    }
                ]
            )
        )
        advisories = [{"id": "CVE-2026-20002", "severity": "CRITICAL", "purl": "pkg:pypi/urllib3@2.2.2"}]
        report = SBOMVEXAuditor().audit(
            parse_sbom_dict(make_compliant_cyclonedx()), vex=vex, advisories=advisories
        )
        self.assertEqual(report.vex_summary["verified_not_affected"], 1)
        self.assertEqual(report.vex_summary["unassessed_advisories"], 0)
        self.assertIn("CVE-2026-20002", report.vex_summary["suppressed_cves"])
        self.assertEqual(report.findings, [])

    def test_88_openvex_not_affected_inline_mitigations_valid(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-20003"},
                        "products": [{"@id": "pkg:pypi/cryptography@42.0.7"}],
                        "status": "not_affected",
                        "justification": "inline_mitigations_already_exist",
                    }
                ]
            )
        )
        report = SBOMVEXAuditor().audit(parse_sbom_dict(make_compliant_cyclonedx()), vex=vex)
        self.assertEqual(report.vex_summary["verified_not_affected"], 1)
        self.assertEqual(report.findings, [])

    def test_89_openvex_not_affected_missing_justification_rejected(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-30001"},
                        "products": [{"@id": "pkg:pypi/urllib3@2.2.2"}],
                        "status": "not_affected",
                    }
                ]
            )
        )
        advisories = [{"id": "CVE-2026-30001", "severity": "CRITICAL", "purl": "pkg:pypi/urllib3@2.2.2"}]
        report = SBOMVEXAuditor().audit(
            parse_sbom_dict(make_compliant_cyclonedx()), vex=vex, advisories=advisories
        )
        self.assertEqual(report.vex_summary["rejected_not_affected"], 1)
        self.assertEqual(report.vex_summary["unassessed_advisories"], 1)
        self.assertTrue(any(f.rule_id == "SBOM-VEX-002" and f.severity == "CRITICAL" for f in report.findings))

    def test_90_openvex_not_affected_forged_justification_rejected(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-30002"},
                        "products": [{"@id": "pkg:pypi/urllib3@2.2.2"}],
                        "status": "not_affected",
                        "justification": "trust_me_bro_not_exploitable",
                    }
                ]
            )
        )
        report = SBOMVEXAuditor().audit(parse_sbom_dict(make_compliant_cyclonedx()), vex=vex)
        self.assertEqual(report.vex_summary["rejected_not_affected"], 1)
        self.assertTrue(any(f.rule_id == "SBOM-VEX-002" and f.severity == "CRITICAL" for f in report.findings))

    def test_91_openvex_component_not_present_contradiction_rejected(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-30003"},
                        "products": [{"@id": "pkg:pypi/urllib3@2.2.2"}],
                        "status": "not_affected",
                        "justification": "component_not_present",
                    }
                ]
            )
        )
        report = SBOMVEXAuditor().audit(parse_sbom_dict(make_compliant_cyclonedx()), vex=vex)
        self.assertEqual(report.vex_summary["rejected_not_affected"], 1)
        self.assertTrue(any(f.rule_id == "SBOM-VEX-002" and "IS present" in f.message for f in report.findings))

    def test_92_openvex_fixed_verified_when_absent(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2025-99999"},
                        "products": [{"@id": "pkg:pypi/urllib3@1.26.5"}],
                        "status": "fixed",
                    }
                ]
            )
        )
        report = SBOMVEXAuditor().audit(parse_sbom_dict(make_compliant_cyclonedx()), vex=vex)
        self.assertEqual(report.vex_summary["fixed_verified"], 1)
        self.assertEqual(report.findings, [])

    def test_93_openvex_fixed_contradicted_when_still_in_sbom(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-40001"},
                        "products": [{"@id": "pkg:pypi/urllib3@2.2.2"}],
                        "status": "fixed",
                    }
                ]
            )
        )
        report = SBOMVEXAuditor().audit(parse_sbom_dict(make_compliant_cyclonedx()), vex=vex)
        self.assertEqual(report.vex_summary["fixed_contradicted"], 1)
        self.assertTrue(any(f.rule_id == "SBOM-VEX-003" and f.severity == "HIGH" for f in report.findings))

    def test_94_openvex_under_investigation_fresh_vs_stale_sla(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-50001"},
                        "products": [{"@id": "pkg:pypi/urllib3@2.2.2"}],
                        "status": "under_investigation",
                        "timestamp": "2026-05-01T00:00:00Z",
                    }
                ]
            )
        )
        fresh = SBOMVEXAuditor(
            under_investigation_sla_days=14,
            reference_now=datetime(2026, 5, 5, tzinfo=timezone.utc),
        ).audit(parse_sbom_dict(make_compliant_cyclonedx()), vex=vex)
        stale = SBOMVEXAuditor(
            under_investigation_sla_days=14,
            reference_now=datetime(2026, 6, 1, tzinfo=timezone.utc),
        ).audit(parse_sbom_dict(make_compliant_cyclonedx()), vex=vex)
        self.assertTrue(any(f.rule_id == "SBOM-VEX-004" and f.severity == "MEDIUM" for f in fresh.findings))
        self.assertTrue(any(f.rule_id == "SBOM-VEX-004" and f.severity == "HIGH" for f in stale.findings))

    def test_95_openvex_invalid_status_flagged(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-60001"},
                        "products": [{"@id": "pkg:pypi/urllib3@2.2.2"}],
                        "status": "ignored_forever",
                    }
                ]
            )
        )
        report = SBOMVEXAuditor().audit(parse_sbom_dict(make_compliant_cyclonedx()), vex=vex)
        self.assertTrue(any(f.rule_id == "SBOM-VEX-001" and "illegal status" in f.message for f in report.findings))

    def test_96_cyclonedx_embedded_vulnerability_unassessed(self) -> None:
        cdx = make_compliant_cyclonedx()
        cdx["vulnerabilities"] = [
            {
                "id": "CVE-2026-77777",
                "ratings": [{"severity": "critical"}],
                "affects": [{"ref": "pkg:pypi/urllib3@2.2.2"}],
            }
        ]
        report = SBOMVEXAuditor().audit(parse_sbom_dict(cdx))
        self.assertEqual(report.vex_summary["unassessed_advisories"], 1)
        self.assertTrue(any(f.rule_id == "SBOM-VEX-005" and f.severity == "CRITICAL" for f in report.findings))

    def test_97_purl_qualifier_insensitive_vex_matching(self) -> None:
        vex = parse_openvex_dict(
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-88888"},
                        "products": [{"@id": "pkg:pypi/urllib3@2.2.2?arch=amd64"}],
                        "status": "not_affected",
                        "justification": "vulnerable_code_not_present",
                    }
                ]
            )
        )
        advisories = [{"id": "CVE-2026-88888", "severity": "HIGH", "purl": "pkg:pypi/urllib3@2.2.2"}]
        report = SBOMVEXAuditor().audit(
            parse_sbom_dict(make_compliant_cyclonedx()), vex=vex, advisories=advisories
        )
        self.assertEqual(report.findings, [])
        self.assertEqual(report.vex_summary["verified_not_affected"], 1)

    def test_98_sbom_report_dict_and_markdown(self) -> None:
        report = SBOMVEXAuditor().audit(parse_sbom_dict(make_compliant_cyclonedx()))
        self.assertIn("SBOM & OpenVEX Supply-Chain Audit Report", report.to_markdown())
        self.assertEqual(report.to_dict()["engine"], "sbom_vex_auditor")


# ---------------------------------------------------------------------------
# 5. Unified CLI & OASIS SARIF 2.1.0 Tests (14 tests)
# ---------------------------------------------------------------------------


class TestUnifiedCLISARIF(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _write_json(self, name: str, data: Any) -> Path:
        p = self.tmp / name
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return p

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_99_cli_audit_openapi_pass_exit_0(self) -> None:
        spec_path = self._write_json("ok.openapi.json", make_secure_openapi())
        code, stdout, _ = self._run_cli(["audit-openapi", str(spec_path)])
        self.assertEqual(code, 0)
        data = json.loads(stdout)
        self.assertEqual(data["gate_decision"], "PASSED")
        self.assertEqual(data["reports"]["openapi"]["score"], 100)

    def test_100_cli_audit_openapi_fail_exit_2(self) -> None:
        bad = make_secure_openapi()
        bad["servers"] = [{"url": "http://plain.example.com"}]
        spec_path = self._write_json("bad.openapi.json", bad)
        code, stdout, _ = self._run_cli(["audit-openapi", str(spec_path), "--fail-on", "high"])
        self.assertEqual(code, 2)
        data = json.loads(stdout)
        self.assertEqual(data["gate_decision"], "BLOCKED")
        self.assertGreaterEqual(data["blocking_findings"], 1)

    def test_101_cli_audit_kong_require_upstream_mtls(self) -> None:
        kong_cfg = make_secure_kong()
        del kong_cfg["services"][0]["client_certificate"]
        kong_path = self._write_json("kong.json", kong_cfg)
        code, stdout, _ = self._run_cli(
            ["audit-kong", str(kong_path), "--require-upstream-mtls", "--fail-on", "medium"]
        )
        self.assertEqual(code, 2)
        data = json.loads(stdout)
        self.assertTrue(any(f["rule_id"] == "KONG-010" for f in data["reports"]["kong"]["findings"]))

    def test_102_cli_audit_sbom_with_valid_vex_passes(self) -> None:
        sbom_p = self._write_json("bom.cdx.json", make_compliant_cyclonedx())
        vex_p = self._write_json(
            "ok.vex.json",
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-11111"},
                        "products": [{"@id": "pkg:pypi/urllib3@2.2.2"}],
                        "status": "not_affected",
                        "justification": "vulnerable_code_not_in_execute_path",
                    }
                ]
            ),
        )
        adv_p = self._write_json(
            "adv.json",
            [{"id": "CVE-2026-11111", "severity": "CRITICAL", "purl": "pkg:pypi/urllib3@2.2.2"}],
        )
        code, stdout, _ = self._run_cli(
            ["audit-sbom", str(sbom_p), "--vex", str(vex_p), "--advisories", str(adv_p)]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["gate_decision"], "PASSED")

    def test_103_cli_audit_sbom_with_forged_vex_blocks(self) -> None:
        sbom_p = self._write_json("bom.cdx.json", make_compliant_cyclonedx())
        vex_p = self._write_json(
            "forged.vex.json",
            make_base_openvex(
                [
                    {
                        "vulnerability": {"name": "CVE-2026-11111"},
                        "products": [{"@id": "pkg:pypi/urllib3@2.2.2"}],
                        "status": "not_affected",
                        "justification": "fake_reason",
                    }
                ]
            ),
        )
        code, _, _ = self._run_cli(
            ["audit-sbom", str(sbom_p), "--vex", str(vex_p), "--fail-on", "critical"]
        )
        self.assertEqual(code, 2)

    def test_104_cli_audit_all_markdown_executive_summary(self) -> None:
        oapi_p = self._write_json("oapi.json", make_secure_openapi())
        kong_p = self._write_json("kong.json", make_secure_kong())
        sbom_p = self._write_json("spdx.json", make_compliant_spdx())
        code, stdout, _ = self._run_cli(
            [
                "audit-all",
                "--openapi",
                str(oapi_p),
                "--kong",
                str(kong_p),
                "--sbom",
                str(sbom_p),
                "--format",
                "markdown",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("Composite Security Score**: **100/100**", stdout)
        self.assertIn("OpenAPI Zero-Trust", stdout)
        self.assertIn("Kong Gateway decK", stdout)
        self.assertIn("SBOM & OpenVEX", stdout)

    def test_105_cli_audit_all_json_combines_all_three_engines(self) -> None:
        oapi_p = self._write_json("oapi.json", make_secure_openapi())
        kong_p = self._write_json("kong.json", make_secure_kong())
        sbom_p = self._write_json("cdx.json", make_compliant_cyclonedx())
        code, stdout, _ = self._run_cli(
            [
                "audit-all",
                "--openapi",
                str(oapi_p),
                "--kong",
                str(kong_p),
                "--sbom",
                str(sbom_p),
                "--format",
                "json",
            ]
        )
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual(set(payload["reports"].keys()), {"openapi", "kong", "sbom_vex"})

    def test_106_cli_sarif_subcommand_full_oasis_210_schema(self) -> None:
        bad_oapi = make_secure_openapi()
        bad_oapi["servers"] = [{"url": "http://plain.example.com"}]
        bad_kong = make_secure_kong()
        bad_kong["services"][0]["host"] = "169.254.169.254"
        bad_sbom = make_compliant_cyclonedx()
        bad_sbom["components"][0]["licenses"] = [{"license": {"id": "AGPL-3.0-only"}}]

        oapi_p = self._write_json("oapi.json", bad_oapi)
        kong_p = self._write_json("kong.json", bad_kong)
        sbom_p = self._write_json("cdx.json", bad_sbom)
        out_sarif = self.tmp / "out.sarif.json"

        code, _, _ = self._run_cli(
            [
                "sarif",
                "--openapi",
                str(oapi_p),
                "--kong",
                str(kong_p),
                "--sbom",
                str(sbom_p),
                "--output",
                str(out_sarif),
                "--fail-on",
                "high",
            ]
        )
        self.assertEqual(code, 2)
        sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], cli.TOOL_NAME)
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertTrue({"OAPI-001", "KONG-008", "SBOM-LIC-002"}.issubset(rule_ids))
        self.assertGreaterEqual(len(run["results"]), 3)
        for res in run["results"]:
            self.assertIn("ruleId", res)
            self.assertIn("ruleIndex", res)
            self.assertIn(res["level"], {"error", "warning", "note"})
            self.assertIn("primaryLocationLineHash", res["partialFingerprints"])
            loc = res["locations"][0]
            self.assertIn("uri", loc["physicalLocation"]["artifactLocation"])
            self.assertIn("fullyQualifiedName", loc["logicalLocations"][0])
        self.assertEqual(run["invocations"][0]["exitCode"], 2)
        self.assertTrue(run["invocations"][0]["executionSuccessful"])

    def test_107_cli_fail_on_critical_allows_high_only(self) -> None:
        bad_oapi = make_secure_openapi()
        bad_oapi["servers"] = [{"url": "http://plain.example.com"}]  # HIGH only
        oapi_p = self._write_json("high_only.json", bad_oapi)
        code, _, _ = self._run_cli(["audit-openapi", str(oapi_p), "--fail-on", "critical"])
        self.assertEqual(code, 0)

    def test_108_cli_fail_on_none_never_blocks(self) -> None:
        bad_kong = make_secure_kong()
        bad_kong["services"][0]["host"] = "169.254.169.254"  # CRITICAL
        kong_p = self._write_json("crit.kong.json", bad_kong)
        code, _, _ = self._run_cli(["audit-kong", str(kong_p), "--fail-on", "none"])
        self.assertEqual(code, 0)

    def test_109_cli_missing_file_returns_exit_1(self) -> None:
        code, _, stderr = self._run_cli(["audit-openapi", str(self.tmp / "nonexistent.json")])
        self.assertEqual(code, 1)
        self.assertIn("Error:", stderr)

    def test_110_cli_malformed_json_returns_exit_1(self) -> None:
        broken = self.tmp / "broken.json"
        broken.write_text("{not valid json", encoding="utf-8")
        code, _, stderr = self._run_cli(["audit-sbom", str(broken)])
        self.assertEqual(code, 1)
        self.assertIn("Error:", stderr)

    def test_111_cli_audit_all_without_inputs_returns_exit_1(self) -> None:
        code, _, stderr = self._run_cli(["audit-all"])
        self.assertEqual(code, 1)
        self.assertIn("supply at least one", stderr)

    def test_112_sarif_fingerprints_are_deterministic(self) -> None:
        bad_oapi = make_secure_openapi()
        bad_oapi["servers"] = [{"url": "http://plain.example.com"}]
        rep = OpenAPIZeroTrustAuditor().audit(bad_oapi, source_file="api.yaml")
        unified = cli.normalize_findings_for_sarif(openapi_report=rep)
        s1 = cli.build_sarif_210(unified)
        s2 = cli.build_sarif_210(unified)
        fp1 = [r["partialFingerprints"]["primaryLocationLineHash"] for r in s1["runs"][0]["results"]]
        fp2 = [r["partialFingerprints"]["primaryLocationLineHash"] for r in s2["runs"][0]["results"]]
        self.assertEqual(fp1, fp2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
