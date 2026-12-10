#!/usr/bin/env python3
"""Comprehensive unit test suite for Book194_EN OTel PII & SIEM Security Suite.

Verifies all 45 deterministic rules (OTELPII-001..020, SIEMENG-001..020,
OBSSEC-001..005), helper primitives (Luhn, HMAC-SHA256, log sanitizer, hash
chaining), OASIS SARIF 2.1.0 generation, and CLI exit codes.
"""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

import otel_pii_redaction_auditor as otel_mod
import siem_pipeline_auditor as siem_mod
import unified_otel_siem_sarif_gate as gate_mod


class TestOtelPiiHelpers(unittest.TestCase):
    """Tests for Luhn PAN validation, HMAC-SHA256 pseudonymization, and duration parsing."""

    def test_luhn_valid_visa_synthetic(self) -> None:
        self.assertTrue(otel_mod.luhn_checksum_valid("4111111111111111"))

    def test_luhn_valid_formatted_with_hyphens(self) -> None:
        self.assertTrue(otel_mod.luhn_checksum_valid("4111-1111-1111-1111"))

    def test_luhn_valid_formatted_with_spaces(self) -> None:
        self.assertTrue(otel_mod.luhn_checksum_valid("5500 0000 0000 0004"))

    def test_luhn_valid_amex_15_digits(self) -> None:
        self.assertTrue(otel_mod.luhn_checksum_valid("378282246310005"))

    def test_luhn_invalid_checksum_rejected(self) -> None:
        self.assertFalse(otel_mod.luhn_checksum_valid("4111111111111112"))

    def test_luhn_rejects_short_number(self) -> None:
        self.assertFalse(otel_mod.luhn_checksum_valid("411111111111"))

    def test_luhn_rejects_long_number(self) -> None:
        self.assertFalse(otel_mod.luhn_checksum_valid("41111111111111111111"))

    def test_luhn_rejects_all_identical_digits(self) -> None:
        self.assertFalse(otel_mod.luhn_checksum_valid("0000000000000000"))

    def test_luhn_rejects_non_digits(self) -> None:
        self.assertFalse(otel_mod.luhn_checksum_valid("4111-ABCD-1111-1111"))

    def test_hmac_pseudonymize_deterministic(self) -> None:
        a = otel_mod.pseudonymize_hmac_sha256("Alice@Example.com", "secret-key")
        b = otel_mod.pseudonymize_hmac_sha256("alice@example.com", "secret-key")
        self.assertEqual(a, b)
        self.assertTrue(a.startswith("hmac_sha256:"))

    def test_hmac_pseudonymize_different_keys_differ(self) -> None:
        a = otel_mod.pseudonymize_hmac_sha256("alice@example.com", "key-1")
        b = otel_mod.pseudonymize_hmac_sha256("alice@example.com", "key-2")
        self.assertNotEqual(a, b)

    def test_hmac_pseudonymize_bytes_key(self) -> None:
        val = otel_mod.pseudonymize_hmac_sha256("user@corp.example", b"raw-bytes-key")
        self.assertEqual(len(val.split(":")[1]), 64)

    def test_parse_duration_milliseconds(self) -> None:
        self.assertAlmostEqual(otel_mod.parse_duration_seconds("500ms") or 0.0, 0.5)

    def test_parse_duration_seconds(self) -> None:
        self.assertAlmostEqual(otel_mod.parse_duration_seconds("15s") or 0.0, 15.0)

    def test_parse_duration_minutes(self) -> None:
        self.assertAlmostEqual(otel_mod.parse_duration_seconds("2m") or 0.0, 120.0)

    def test_parse_duration_hours(self) -> None:
        self.assertAlmostEqual(otel_mod.parse_duration_seconds("1h") or 0.0, 3600.0)

    def test_parse_duration_numeric_input(self) -> None:
        self.assertAlmostEqual(otel_mod.parse_duration_seconds(30) or 0.0, 30.0)

    def test_parse_duration_invalid_returns_none(self) -> None:
        self.assertIsNone(otel_mod.parse_duration_seconds("invalid"))
        self.assertIsNone(otel_mod.parse_duration_seconds(True))


class TestOtelPiiRedactionRules(unittest.TestCase):
    """Tests covering all 20 deterministic rules OTELPII-001 through OTELPII-020."""

    def setUp(self) -> None:
        self.auditor = otel_mod.OtelPiiRedactionAuditor(production_mode=True)
        self.clean_cfg = otel_mod.build_secure_baseline_config()
        self.clean_samples = otel_mod.build_clean_telemetry_samples()

    def _rule_ids(
        self, cfg: dict | None = None, samples: dict | None = None
    ) -> list[str]:
        findings = self.auditor.audit(
            self.clean_cfg if cfg is None else cfg,
            self.clean_samples if samples is None else samples,
        )
        return [f.rule_id for f in findings]

    def test_secure_baseline_has_zero_findings(self) -> None:
        self.assertEqual(self._rule_ids(), [])

    def test_rule_catalog_has_20_rules(self) -> None:
        self.assertEqual(len(otel_mod.RULE_CATALOG), 20)
        for i in range(1, 21):
            self.assertIn(f"OTELPII-{i:03d}", otel_mod.RULE_CATALOG)

    def test_otelpii_001_triggers_when_tls_missing(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        del cfg["receivers"]["otlp"]["protocols"]["grpc"]["tls"]
        self.assertIn("OTELPII-001", self._rule_ids(cfg=cfg))

    def test_otelpii_001_triggers_when_tls_insecure_true(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["receivers"]["otlp"]["protocols"]["http"]["tls"]["insecure"] = True
        self.assertIn("OTELPII-001", self._rule_ids(cfg=cfg))

    def test_otelpii_001_triggers_when_cert_file_empty(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["receivers"]["otlp"]["protocols"]["grpc"]["tls"]["cert_file"] = ""
        self.assertIn("OTELPII-001", self._rule_ids(cfg=cfg))

    def test_otelpii_001_triggers_when_key_file_missing(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        del cfg["receivers"]["otlp"]["protocols"]["grpc"]["tls"]["key_file"]
        self.assertIn("OTELPII-001", self._rule_ids(cfg=cfg))

    def test_otelpii_002_triggers_without_mtls_or_auth(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        del cfg["receivers"]["otlp"]["protocols"]["grpc"]["tls"]["client_ca_file"]
        del cfg["receivers"]["otlp"]["protocols"]["grpc"]["auth"]
        self.assertIn("OTELPII-002", self._rule_ids(cfg=cfg))

    def test_otelpii_002_passes_with_mtls_only(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        del cfg["receivers"]["otlp"]["protocols"]["grpc"]["auth"]
        self.assertNotIn("OTELPII-002", self._rule_ids(cfg=cfg))

    def test_otelpii_002_passes_with_oidc_auth_only(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        del cfg["receivers"]["otlp"]["protocols"]["grpc"]["tls"]["client_ca_file"]
        self.assertNotIn("OTELPII-002", self._rule_ids(cfg=cfg))

    def test_otelpii_003_triggers_on_wildcard_without_auth(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        proto = cfg["receivers"]["otlp"]["protocols"]["grpc"]
        proto["endpoint"] = "0.0.0.0:4317"
        del proto["tls"]["client_ca_file"]
        del proto["auth"]
        self.assertIn("OTELPII-003", self._rule_ids(cfg=cfg))

    def test_otelpii_003_triggers_on_ipv6_wildcard_without_auth(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        proto = cfg["receivers"]["otlp"]["protocols"]["http"]
        proto["endpoint"] = "[::]:4318"
        del proto["tls"]["client_ca_file"]
        del proto["auth"]
        self.assertIn("OTELPII-003", self._rule_ids(cfg=cfg))

    def test_otelpii_003_passes_on_wildcard_with_mtls(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["receivers"]["otlp"]["protocols"]["grpc"]["endpoint"] = "0.0.0.0:4317"
        self.assertNotIn("OTELPII-003", self._rule_ids(cfg=cfg))

    def test_otelpii_004_triggers_when_memory_limiter_missing(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["service"]["pipelines"]["traces"]["processors"] = ["redaction", "batch"]
        self.assertIn("OTELPII-004", self._rule_ids(cfg=cfg))

    def test_otelpii_004_triggers_when_memory_limiter_not_first(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["service"]["pipelines"]["logs"]["processors"] = [
            "redaction",
            "memory_limiter",
            "batch",
        ]
        self.assertIn("OTELPII-004", self._rule_ids(cfg=cfg))

    def test_otelpii_005_triggers_when_no_redaction_or_transform(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["service"]["pipelines"]["traces"]["processors"] = [
            "memory_limiter",
            "batch",
        ]
        self.assertIn("OTELPII-005", self._rule_ids(cfg=cfg))

    def test_otelpii_005_passes_with_transform_only(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["service"]["pipelines"]["traces"]["processors"] = [
            "memory_limiter",
            "transform/pii",
            "batch",
        ]
        self.assertNotIn("OTELPII-005", self._rule_ids(cfg=cfg))

    def test_otelpii_006_triggers_on_allow_all_keys_true(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["processors"]["redaction"]["allow_all_keys"] = True
        self.assertIn("OTELPII-006", self._rule_ids(cfg=cfg))

    def test_otelpii_006_triggers_on_empty_allowed_keys(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["processors"]["redaction"]["allowed_keys"] = []
        self.assertIn("OTELPII-006", self._rule_ids(cfg=cfg))

    def test_otelpii_006_triggers_on_wildcard_allowed_keys(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["processors"]["redaction"]["allowed_keys"] = ["service.name", "*"]
        self.assertIn("OTELPII-006", self._rule_ids(cfg=cfg))

    def test_otelpii_007_detects_ssn_in_span_attribute(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["customer.ssn"] = "123-45-6789"
        self.assertIn("OTELPII-007", self._rule_ids(samples=samples))

    def test_otelpii_007_detects_ssn_in_log_body(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["logs"][0]["body"] = "Applicant SSN 987-65-4321 verified"
        self.assertIn("OTELPII-007", self._rule_ids(samples=samples))

    def test_otelpii_007_ignores_redacted_ssn(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["customer.ssn"] = "[REDACTED]"
        self.assertNotIn("OTELPII-007", self._rule_ids(samples=samples))

    def test_otelpii_008_detects_luhn_valid_pan_in_span(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["payment.card"] = "4111-1111-1111-1111"
        self.assertIn("OTELPII-008", self._rule_ids(samples=samples))

    def test_otelpii_008_detects_luhn_valid_pan_in_log_body(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["logs"][0]["body"] = "Declined card 5500000000000004 during retry"
        self.assertIn("OTELPII-008", self._rule_ids(samples=samples))

    def test_otelpii_008_ignores_luhn_invalid_16_digits(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["logs"][0]["body"] = "Tracking reference 4111111111111112 completed"
        self.assertNotIn("OTELPII-008", self._rule_ids(samples=samples))

    def test_otelpii_009_detects_jwt_in_log_body(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        samples["logs"][0]["body"] = f"Auth failed for token {fake_jwt}"
        self.assertIn("OTELPII-009", self._rule_ids(samples=samples))

    def test_otelpii_009_detects_bearer_token_header(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["logs"][0]["attributes"]["http.request.header.authorization"] = (
            "Bearer synthetic_secret_token_987654321"
        )
        self.assertIn("OTELPII-009", self._rule_ids(samples=samples))

    def test_otelpii_009_ignores_redacted_auth_header(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["logs"][0]["attributes"]["http.request.header.authorization"] = "[REDACTED]"
        self.assertNotIn("OTELPII-009", self._rule_ids(samples=samples))

    def test_otelpii_010_detects_aws_access_key(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["aws.key"] = "AKIA" + "IOSFODNN7EXAMPLE"
        self.assertIn("OTELPII-010", self._rule_ids(samples=samples))

    def test_otelpii_010_detects_github_pat(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["logs"][0]["body"] = "Token " + "ghp_" + "1234567890abcdef1234567890abcdef1234"
        self.assertIn("OTELPII-010", self._rule_ids(samples=samples))

    def test_otelpii_010_detects_stripe_secret_key(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["logs"][0]["body"] = "Stripe " + "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUv"
        self.assertIn("OTELPII-010", self._rule_ids(samples=samples))

    def test_otelpii_010_detects_slack_token(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["logs"][0]["body"] = "Bot " + "xox" + "b-123456789012-123456789012-abcdefgh"
        self.assertIn("OTELPII-010", self._rule_ids(samples=samples))

    def test_otelpii_010_detects_pem_private_key(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["logs"][0]["body"] = "-----BEGIN " + "RSA PRIVATE KEY-----"
        self.assertIn("OTELPII-010", self._rule_ids(samples=samples))

    def test_otelpii_011_detects_unmasked_email(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["user.email"] = "jane.doe@example.org"
        self.assertIn("OTELPII-011", self._rule_ids(samples=samples))

    def test_otelpii_011_detects_unmasked_phone(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["user.phone"] = "+1-415-555-0199"
        self.assertIn("OTELPII-011", self._rule_ids(samples=samples))

    def test_otelpii_011_detects_unmasked_client_ip(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["client.address"] = "203.0.113.42"
        self.assertIn("OTELPII-011", self._rule_ids(samples=samples))

    def test_otelpii_011_passes_with_hmac_pseudonym(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["user.email"] = otel_mod.pseudonymize_hmac_sha256(
            "jane.doe@example.org", "k1"
        )
        self.assertNotIn("OTELPII-011", self._rule_ids(samples=samples))

    def test_otelpii_011_ignores_loopback_ip(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["net.host.ip"] = "127.0.0.1"
        self.assertNotIn("OTELPII-011", self._rule_ids(samples=samples))

    def test_otelpii_012_detects_sensitive_baggage_dict_key(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["baggage"]["user_email"] = "bob@example.com"
        self.assertIn("OTELPII-012", self._rule_ids(samples=samples))

    def test_otelpii_012_detects_sensitive_baggage_header_string(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["baggage"] = "tenant=acme,session_token=abc12345"
        self.assertIn("OTELPII-012", self._rule_ids(samples=samples))

    def test_otelpii_012_detects_baggage_embedded_in_span_attr(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["http.request.header.baggage"] = (
            "region=us,patient_id=99182"
        )
        self.assertIn("OTELPII-012", self._rule_ids(samples=samples))

    def test_otelpii_012_passes_clean_baggage(self) -> None:
        self.assertNotIn("OTELPII-012", self._rule_ids())

    def test_otelpii_013_detects_unparameterized_sql_where_literal(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["db.statement"] = (
            "SELECT * FROM users WHERE email = 'alice@example.com'"
        )
        self.assertIn("OTELPII-013", self._rule_ids(samples=samples))

    def test_otelpii_013_detects_unparameterized_sql_values(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["db.statement"] = (
            "INSERT INTO patients (name) VALUES ('John Doe')"
        )
        self.assertIn("OTELPII-013", self._rule_ids(samples=samples))

    def test_otelpii_013_detects_config_record_sql_literals(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["instrumentation"] = {"db": {"record_sql_literals": True}}
        self.assertIn("OTELPII-013", self._rule_ids(cfg=cfg))

    def test_otelpii_013_passes_parameterized_sql(self) -> None:
        self.assertNotIn("OTELPII-013", self._rule_ids())

    def test_otelpii_014_detects_unredacted_genai_prompt(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["gen_ai.prompt"] = (
            "Summarize lab results for patient Sarah Connor"
        )
        self.assertIn("OTELPII-014", self._rule_ids(samples=samples))

    def test_otelpii_014_detects_unredacted_genai_completion(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["spans"][0]["attributes"]["gen_ai.completion"] = (
            "Diagnosis summary: hypertension follow-up"
        )
        self.assertIn("OTELPII-014", self._rule_ids(samples=samples))

    def test_otelpii_014_detects_config_genai_capture_without_redaction(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["instrumentation"] = {
            "genai": {"capture_content": True, "redact_prompts": False}
        }
        self.assertIn("OTELPII-014", self._rule_ids(cfg=cfg))

    def test_otelpii_014_passes_when_prompt_redacted(self) -> None:
        self.assertNotIn("OTELPII-014", self._rule_ids())

    def test_otelpii_015_detects_detailed_debug_exporter_in_prod(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["debug"] = {"verbosity": "detailed"}
        cfg["service"]["pipelines"]["traces"]["exporters"].append("debug")
        self.assertIn("OTELPII-015", self._rule_ids(cfg=cfg))

    def test_otelpii_015_detects_logging_exporter_debug_loglevel(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["logging"] = {"loglevel": "debug"}
        self.assertIn("OTELPII-015", self._rule_ids(cfg=cfg))

    def test_otelpii_015_allows_detailed_debug_when_non_prod(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["debug"] = {"verbosity": "detailed"}
        non_prod = otel_mod.OtelPiiRedactionAuditor(production_mode=False)
        ids = [f.rule_id for f in non_prod.audit(cfg, self.clean_samples)]
        self.assertNotIn("OTELPII-015", ids)

    def test_otelpii_016_detects_insecure_skip_verify_true(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["otlp/siem"]["tls"]["insecure_skip_verify"] = True
        self.assertIn("OTELPII-016", self._rule_ids(cfg=cfg))

    def test_otelpii_016_detects_tls_min_version_1_1(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["otlp/siem"]["tls"]["min_version"] = "1.1"
        self.assertIn("OTELPII-016", self._rule_ids(cfg=cfg))

    def test_otelpii_016_detects_plaintext_http_exporter(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["otlp/siem"]["endpoint"] = "http://siem.internal:4318"
        self.assertIn("OTELPII-016", self._rule_ids(cfg=cfg))

    def test_otelpii_016_detects_tls_insecure_flag(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["otlp/siem"]["tls"]["insecure"] = True
        self.assertIn("OTELPII-016", self._rule_ids(cfg=cfg))

    def test_otelpii_017_detects_disabled_sending_queue(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["otlp/siem"]["sending_queue"]["enabled"] = False
        self.assertIn("OTELPII-017", self._rule_ids(cfg=cfg))

    def test_otelpii_017_detects_oversized_queue(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["otlp/siem"]["sending_queue"]["queue_size"] = 250000
        self.assertIn("OTELPII-017", self._rule_ids(cfg=cfg))

    def test_otelpii_017_detects_disabled_retry_on_failure(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["otlp/siem"]["retry_on_failure"]["enabled"] = False
        self.assertIn("OTELPII-017", self._rule_ids(cfg=cfg))

    def test_otelpii_017_detects_zero_max_elapsed_time(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["otlp/siem"]["retry_on_failure"]["max_elapsed_time"] = "0s"
        self.assertIn("OTELPII-017", self._rule_ids(cfg=cfg))

    def test_otelpii_018_detects_user_id_metric_label(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["metrics"][0]["attributes"]["user_id"] = "usr_9981"
        self.assertIn("OTELPII-018", self._rule_ids(samples=samples))

    def test_otelpii_018_detects_trace_id_metric_label(self) -> None:
        samples = copy.deepcopy(self.clean_samples)
        samples["metrics"][0]["attributes"]["trace_id"] = "4bf92f3577b34da6a3ce929d0e0e4736"
        self.assertIn("OTELPII-018", self._rule_ids(samples=samples))

    def test_otelpii_018_detects_config_metric_resource_attr(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["metrics"] = {"resource_attributes": ["session_id"]}
        self.assertIn("OTELPII-018", self._rule_ids(cfg=cfg))

    def test_otelpii_019_detects_missing_batch_processor(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["service"]["pipelines"]["metrics"]["processors"] = [
            "memory_limiter",
            "transform/pii",
        ]
        self.assertIn("OTELPII-019", self._rule_ids(cfg=cfg))

    def test_otelpii_019_detects_excessive_batch_timeout(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["processors"]["batch"]["timeout"] = "120s"
        self.assertIn("OTELPII-019", self._rule_ids(cfg=cfg))

    def test_otelpii_019_detects_excessive_batch_max_size(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["processors"]["batch"]["send_batch_max_size"] = 100000
        self.assertIn("OTELPII-019", self._rule_ids(cfg=cfg))

    def test_otelpii_020_detects_public_zpages(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["extensions"]["zpages"] = {"endpoint": "0.0.0.0:55679"}
        self.assertIn("OTELPII-020", self._rule_ids(cfg=cfg))

    def test_otelpii_020_detects_public_pprof(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["extensions"]["pprof"] = {"endpoint": ":1777"}
        self.assertIn("OTELPII-020", self._rule_ids(cfg=cfg))

    def test_otelpii_020_detects_public_health_check(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["extensions"]["health_check"] = {"endpoint": "0.0.0.0:13133"}
        self.assertIn("OTELPII-020", self._rule_ids(cfg=cfg))

    def test_otelpii_020_passes_loopback_zpages(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["extensions"]["zpages"] = {"endpoint": "127.0.0.1:55679"}
        self.assertNotIn("OTELPII-020", self._rule_ids(cfg=cfg))

    def test_otelpii_finding_serialization_contains_ls111_tool231(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["exporters"]["otlp/siem"]["tls"]["insecure_skip_verify"] = True
        findings = self.auditor.audit(cfg, self.clean_samples)
        self.assertEqual(findings[0].tool_ref, "LS-111:tool_231")
        as_dict = findings[0].to_dict()
        self.assertEqual(as_dict["rule_id"], "OTELPII-016")


class TestSiemPipelineHelpers(unittest.TestCase):
    """Tests for log sanitizer and cryptographic batch hash-chain verification."""

    def test_sanitize_log_message_strips_crlf(self) -> None:
        raw = "user=alice\r\n2026-01-01 INFO admin=true"
        cleaned = siem_mod.sanitize_log_message(raw)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\n", cleaned)

    def test_sanitize_log_message_strips_ansi(self) -> None:
        raw = "\x1b[31mALERT\x1b[0m clean"
        self.assertEqual(siem_mod.sanitize_log_message(raw), "ALERT clean")

    def test_sanitize_log_message_strips_encoded_crlf(self) -> None:
        raw = "login%0d%0aforged=true"
        self.assertNotIn("%0d", siem_mod.sanitize_log_message(raw).lower())

    def test_batch_chain_digest_deterministic(self) -> None:
        records = [{"event": "login", "ts": "2026-01-01T00:00:00Z"}]
        d1 = siem_mod.compute_batch_chain_digest("0" * 64, records)
        d2 = siem_mod.compute_batch_chain_digest("0" * 64, records)
        self.assertEqual(d1, d2)
        self.assertEqual(len(d1), 64)

    def test_verify_batch_chain_succeeds_for_valid_chain(self) -> None:
        genesis = "0" * 64
        b1 = [{"id": 1}]
        d1 = siem_mod.compute_batch_chain_digest(genesis, b1)
        b2 = [{"id": 2}]
        d2 = siem_mod.compute_batch_chain_digest(d1, b2)
        self.assertTrue(siem_mod.verify_batch_chain(genesis, [(b1, d1), (b2, d2)]))

    def test_verify_batch_chain_detects_tampering(self) -> None:
        genesis = "0" * 64
        b1 = [{"id": 1}]
        d1 = siem_mod.compute_batch_chain_digest(genesis, b1)
        b2 = [{"id": 2}]
        d2 = siem_mod.compute_batch_chain_digest(d1, b2)
        tampered_b1 = [{"id": 999}]
        self.assertFalse(
            siem_mod.verify_batch_chain(genesis, [(tampered_b1, d1), (b2, d2)])
        )


class TestSiemPipelineRules(unittest.TestCase):
    """Tests covering all 20 deterministic rules SIEMENG-001 through SIEMENG-020."""

    def setUp(self) -> None:
        self.auditor = siem_mod.SiemPipelineAuditor()
        self.clean_cfg = siem_mod.build_secure_siem_baseline_config()

    def _rule_ids(
        self, cfg: dict | None = None, events: list[dict] | None = None
    ) -> list[str]:
        findings = self.auditor.audit(
            self.clean_cfg if cfg is None else cfg, events or []
        )
        return [f.rule_id for f in findings]

    def test_secure_siem_baseline_has_zero_findings(self) -> None:
        self.assertEqual(self._rule_ids(), [])

    def test_siem_rule_catalog_has_20_rules(self) -> None:
        self.assertEqual(len(siem_mod.RULE_CATALOG), 20)
        for i in range(1, 21):
            self.assertIn(f"SIEMENG-{i:03d}", siem_mod.RULE_CATALOG)

    def test_siemeng_001_triggers_when_normalization_disabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["normalization"]["enabled"] = False
        self.assertIn("SIEMENG-001", self._rule_ids(cfg=cfg))

    def test_siemeng_001_triggers_on_custom_non_canonical_schema(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["normalization"]["schema"] = "proprietary_raw"
        self.assertIn("SIEMENG-001", self._rule_ids(cfg=cfg))

    def test_siemeng_001_passes_with_ecs_schema(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["normalization"]["schema"] = "ecs"
        self.assertNotIn("SIEMENG-001", self._rule_ids(cfg=cfg))

    def test_siemeng_002_triggers_when_utc_not_enforced(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["timestamp"]["utc_rfc3339_enforced"] = False
        self.assertIn("SIEMENG-002", self._rule_ids(cfg=cfg))

    def test_siemeng_002_triggers_on_excessive_clock_skew(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["timestamp"]["max_clock_skew_seconds"] = 3600
        self.assertIn("SIEMENG-002", self._rule_ids(cfg=cfg))

    def test_siemeng_002_triggers_on_zero_clock_skew(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["timestamp"]["max_clock_skew_seconds"] = 0
        self.assertIn("SIEMENG-002", self._rule_ids(cfg=cfg))

    def test_siemeng_003_triggers_when_strip_crlf_disabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["sanitization"]["strip_crlf"] = False
        self.assertIn("SIEMENG-003", self._rule_ids(cfg=cfg))

    def test_siemeng_003_triggers_when_strip_ansi_disabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["sanitization"]["strip_ansi"] = False
        self.assertIn("SIEMENG-003", self._rule_ids(cfg=cfg))

    def test_siemeng_003_triggers_when_json_smuggling_guard_disabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["sanitization"]["prevent_json_smuggling"] = False
        self.assertIn("SIEMENG-003", self._rule_ids(cfg=cfg))

    def test_siemeng_004_detects_crlf_in_event_field(self) -> None:
        events = [{"message": "auth ok\r\nINFO user=root role=admin"}]
        self.assertIn("SIEMENG-004", self._rule_ids(events=events))

    def test_siemeng_004_detects_ansi_escape_in_event(self) -> None:
        events = [{"message": "login \x1b[2J\x1b[H cleared"}]
        self.assertIn("SIEMENG-004", self._rule_ids(events=events))

    def test_siemeng_004_detects_url_encoded_crlf(self) -> None:
        events = [{"user_agent": "Mozilla/5.0%0d%0aFakeEntry"}]
        self.assertIn("SIEMENG-004", self._rule_ids(events=events))

    def test_siemeng_004_passes_clean_events(self) -> None:
        events = [{"message": "Normalized OCSF authentication success", "actor": "svc-1"}]
        self.assertNotIn("SIEMENG-004", self._rule_ids(events=events))

    def test_siemeng_005_triggers_when_dlq_disabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["dlq"]["enabled"] = False
        self.assertIn("SIEMENG-005", self._rule_ids(cfg=cfg))

    def test_siemeng_005_triggers_when_dlq_destination_empty(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["ingestion"]["dlq"]["destination"] = ""
        self.assertIn("SIEMENG-005", self._rule_ids(cfg=cfg))

    def test_siemeng_006_triggers_when_worm_disabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["archive"]["worm_enabled"] = False
        self.assertIn("SIEMENG-006", self._rule_ids(cfg=cfg))

    def test_siemeng_006_triggers_on_governance_mode_instead_of_compliance(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["archive"]["object_lock_mode"] = "GOVERNANCE"
        self.assertIn("SIEMENG-006", self._rule_ids(cfg=cfg))

    def test_siemeng_007_triggers_when_hot_retention_under_90(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["retention"]["hot_days"] = 30
        self.assertIn("SIEMENG-007", self._rule_ids(cfg=cfg))

    def test_siemeng_007_triggers_when_cold_retention_under_365(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["retention"]["cold_days"] = 180
        self.assertIn("SIEMENG-007", self._rule_ids(cfg=cfg))

    def test_siemeng_008_triggers_when_archive_not_cmk(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["encryption"]["archive_kms_mode"] = "AWS_MANAGED"
        self.assertIn("SIEMENG-008", self._rule_ids(cfg=cfg))

    def test_siemeng_008_triggers_when_index_cmk_key_missing(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["encryption"]["index_kms_key_id"] = ""
        self.assertIn("SIEMENG-008", self._rule_ids(cfg=cfg))

    def test_siemeng_009_triggers_on_non_soc_wildcard_access(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["rbac"]["roles"].append(
            {"name": "marketing_analyst", "is_soc_role": False, "index_patterns": ["*"]}
        )
        self.assertIn("SIEMENG-009", self._rule_ids(cfg=cfg))

    def test_siemeng_009_triggers_on_non_soc_logs_wildcard(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["rbac"]["roles"].append(
            {"name": "qa_reader", "is_soc_role": False, "index_patterns": ["logs-*"]}
        )
        self.assertIn("SIEMENG-009", self._rule_ids(cfg=cfg))

    def test_siemeng_009_allows_soc_admin_wildcard(self) -> None:
        self.assertNotIn("SIEMENG-009", self._rule_ids())

    def test_siemeng_010_triggers_without_tenant_isolation(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["multi_tenant"]["tenant_index_isolation"] = False
        self.assertIn("SIEMENG-010", self._rule_ids(cfg=cfg))

    def test_siemeng_010_triggers_without_fls(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["multi_tenant"]["field_level_security"] = False
        self.assertIn("SIEMENG-010", self._rule_ids(cfg=cfg))

    def test_siemeng_010_passes_when_single_tenant_explicit(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["multi_tenant"] = {"enabled": False}
        self.assertNotIn("SIEMENG-010", self._rule_ids(cfg=cfg))

    def test_siemeng_011_triggers_when_lag_alert_disabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["monitoring"]["ingestion_lag_alert_enabled"] = False
        self.assertIn("SIEMENG-011", self._rule_ids(cfg=cfg))

    def test_siemeng_011_triggers_when_drop_rate_alert_disabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["monitoring"]["drop_rate_alert_enabled"] = False
        self.assertIn("SIEMENG-011", self._rule_ids(cfg=cfg))

    def test_siemeng_011_triggers_when_max_lag_too_high(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["monitoring"]["max_lag_seconds"] = 900
        self.assertIn("SIEMENG-011", self._rule_ids(cfg=cfg))

    def test_siemeng_012_triggers_when_rule_missing_mitre_tactic(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["detections"]["rules"][0]["mitre_tactic"] = ""
        self.assertIn("SIEMENG-012", self._rule_ids(cfg=cfg))

    def test_siemeng_012_triggers_when_no_active_rules(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["detections"]["rules"] = []
        self.assertIn("SIEMENG-012", self._rule_ids(cfg=cfg))

    def test_siemeng_013_triggers_when_cloudtrail_tamper_missing(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["detections"]["rules"] = [
            r for r in cfg["detections"]["rules"] if r["category"] != "cloudtrail_tamper"
        ]
        self.assertIn("SIEMENG-013", self._rule_ids(cfg=cfg))

    def test_siemeng_013_triggers_when_secret_exfil_missing(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["detections"]["rules"] = [
            r for r in cfg["detections"]["rules"] if r["category"] != "secret_exfiltration"
        ]
        self.assertIn("SIEMENG-013", self._rule_ids(cfg=cfg))

    def test_siemeng_013_accepts_coverage_alias(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["detections"]["rules"][1]["category"] = "audit_log_tamper"
        self.assertNotIn("SIEMENG-013", self._rule_ids(cfg=cfg))

    def test_siemeng_014_triggers_without_dedup_or_throttle(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["detections"]["default_dedup_window_seconds"] = 0
        cfg["detections"]["rules"][0]["dedup_window_seconds"] = 0
        self.assertIn("SIEMENG-014", self._rule_ids(cfg=cfg))

    def test_siemeng_014_passes_with_throttle_enabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["detections"]["default_dedup_window_seconds"] = 0
        cfg["detections"]["rules"][0]["dedup_window_seconds"] = 0
        cfg["detections"]["rules"][0]["throttle_enabled"] = True
        self.assertNotIn("SIEMENG-014", self._rule_ids(cfg=cfg))

    def test_siemeng_015_triggers_when_ci_replay_disabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["detections"]["ci_replay_tests_enabled"] = False
        self.assertIn("SIEMENG-015", self._rule_ids(cfg=cfg))

    def test_siemeng_015_triggers_when_rule_has_zero_unit_tests(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["detections"]["rules"][2]["unit_test_count"] = 0
        self.assertIn("SIEMENG-015", self._rule_ids(cfg=cfg))

    def test_siemeng_016_triggers_when_rotation_exceeds_90_days(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["auth"]["tokens"][0]["rotation_days"] = 180
        self.assertIn("SIEMENG-016", self._rule_ids(cfg=cfg))

    def test_siemeng_016_triggers_on_wildcard_token_scope(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["auth"]["tokens"][0]["scopes"] = ["*"]
        self.assertIn("SIEMENG-016", self._rule_ids(cfg=cfg))

    def test_siemeng_016_triggers_when_tokens_list_empty(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["auth"]["tokens"] = []
        self.assertIn("SIEMENG-016", self._rule_ids(cfg=cfg))

    def test_siemeng_017_triggers_on_http_alert_sink(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["alert_sinks"][0]["url"] = "http://soar.internal/hooks"
        self.assertIn("SIEMENG-017", self._rule_ids(cfg=cfg))

    def test_siemeng_017_triggers_on_tls_verify_false(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["alert_sinks"][0]["tls_verify"] = False
        self.assertIn("SIEMENG-017", self._rule_ids(cfg=cfg))

    def test_siemeng_018_triggers_when_ingest_cap_missing(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["finops"]["daily_ingest_cap_gb"] = 0
        self.assertIn("SIEMENG-018", self._rule_ids(cfg=cfg))

    def test_siemeng_018_triggers_when_cardinality_drop_filter_off(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["finops"]["cardinality_drop_filter_enabled"] = False
        self.assertIn("SIEMENG-018", self._rule_ids(cfg=cfg))

    def test_siemeng_019_triggers_when_hash_chaining_disabled(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["archive"]["hash_chaining_enabled"] = False
        self.assertIn("SIEMENG-019", self._rule_ids(cfg=cfg))

    def test_siemeng_019_triggers_on_weak_md5_digest(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["archive"]["digest_algorithm"] = "MD5"
        self.assertIn("SIEMENG-019", self._rule_ids(cfg=cfg))

    def test_siemeng_020_triggers_when_admin_queries_not_audited(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["audit_trail"]["log_admin_queries"] = False
        self.assertIn("SIEMENG-020", self._rule_ids(cfg=cfg))

    def test_siemeng_020_triggers_when_rule_changes_not_audited(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["audit_trail"]["log_rule_changes"] = False
        self.assertIn("SIEMENG-020", self._rule_ids(cfg=cfg))

    def test_siem_finding_tool_ref_is_ls100_tool236(self) -> None:
        cfg = copy.deepcopy(self.clean_cfg)
        cfg["archive"]["worm_enabled"] = False
        findings = self.auditor.audit(cfg)
        self.assertEqual(findings[0].tool_ref, "LS-100:tool_236")
        self.assertEqual(siem_mod.PRODUCT_PRICE, "$699")


class TestUnifiedSarifGateAndCrossSignalRules(unittest.TestCase):
    """Tests for OBSSEC-001..005 escalations, risk scoring, SARIF 2.1.0, and CLI."""

    def setUp(self) -> None:
        self.otel_cfg = otel_mod.build_secure_baseline_config()
        self.siem_cfg = siem_mod.build_secure_siem_baseline_config()
        self.samples = otel_mod.build_clean_telemetry_samples()

    def test_clean_unified_audit_zero_risk_score(self) -> None:
        report = gate_mod.run_unified_audit(self.otel_cfg, self.siem_cfg, self.samples)
        self.assertEqual(report["risk_score"], 0)
        self.assertEqual(report["total_findings"], 0)
        self.assertEqual(report["cross_signal_escalations"], [])

    def test_obssec_001_pii_leak_plus_insecure_exporter(self) -> None:
        otel_cfg = copy.deepcopy(self.otel_cfg)
        samples = copy.deepcopy(self.samples)
        otel_cfg["exporters"]["otlp/siem"]["tls"]["insecure_skip_verify"] = True
        samples["spans"][0]["attributes"]["customer.ssn"] = "123-45-6789"
        report = gate_mod.run_unified_audit(otel_cfg, self.siem_cfg, samples)
        self.assertIn("OBSSEC-001", report["cross_signal_escalations"])

    def test_obssec_001_not_triggered_without_transport_flaw(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["spans"][0]["attributes"]["customer.ssn"] = "123-45-6789"
        report = gate_mod.run_unified_audit(self.otel_cfg, self.siem_cfg, samples)
        self.assertNotIn("OBSSEC-001", report["cross_signal_escalations"])

    def test_obssec_002_pii_leak_into_broad_rbac_siem(self) -> None:
        siem_cfg = copy.deepcopy(self.siem_cfg)
        samples = copy.deepcopy(self.samples)
        samples["spans"][0]["attributes"]["user.email"] = "victim@example.com"
        siem_cfg["rbac"]["roles"].append(
            {"name": "intern", "is_soc_role": False, "index_patterns": ["*"]}
        )
        report = gate_mod.run_unified_audit(self.otel_cfg, siem_cfg, samples)
        self.assertIn("OBSSEC-002", report["cross_signal_escalations"])

    def test_obssec_002_missing_redaction_and_broken_tenancy(self) -> None:
        otel_cfg = copy.deepcopy(self.otel_cfg)
        siem_cfg = copy.deepcopy(self.siem_cfg)
        otel_cfg["processors"]["redaction"]["allow_all_keys"] = True
        siem_cfg["multi_tenant"]["tenant_index_isolation"] = False
        report = gate_mod.run_unified_audit(otel_cfg, siem_cfg, self.samples)
        self.assertIn("OBSSEC-002", report["cross_signal_escalations"])

    def test_obssec_003_log_injection_plus_non_worm_archive(self) -> None:
        siem_cfg = copy.deepcopy(self.siem_cfg)
        samples = copy.deepcopy(self.samples)
        siem_cfg["archive"]["worm_enabled"] = False
        samples["siem_events"] = [{"msg": "ok\r\nforged_admin=true"}]
        report = gate_mod.run_unified_audit(self.otel_cfg, siem_cfg, samples)
        self.assertIn("OBSSEC-003", report["cross_signal_escalations"])

    def test_obssec_003_sanitizer_off_plus_no_hash_chain(self) -> None:
        siem_cfg = copy.deepcopy(self.siem_cfg)
        siem_cfg["ingestion"]["sanitization"]["strip_crlf"] = False
        siem_cfg["archive"]["hash_chaining_enabled"] = False
        report = gate_mod.run_unified_audit(self.otel_cfg, siem_cfg, self.samples)
        self.assertIn("OBSSEC-003", report["cross_signal_escalations"])

    def test_obssec_004_public_otlp_plus_missing_finops_cap(self) -> None:
        otel_cfg = copy.deepcopy(self.otel_cfg)
        siem_cfg = copy.deepcopy(self.siem_cfg)
        otel_cfg["extensions"]["pprof"] = {"endpoint": "0.0.0.0:1777"}
        siem_cfg["finops"]["daily_ingest_cap_gb"] = 0
        report = gate_mod.run_unified_audit(otel_cfg, siem_cfg, self.samples)
        self.assertIn("OBSSEC-004", report["cross_signal_escalations"])

    def test_obssec_005_oom_risk_plus_detection_gap(self) -> None:
        otel_cfg = copy.deepcopy(self.otel_cfg)
        siem_cfg = copy.deepcopy(self.siem_cfg)
        otel_cfg["service"]["pipelines"]["traces"]["processors"] = [
            "redaction",
            "batch",
        ]
        siem_cfg["detections"]["ci_replay_tests_enabled"] = False
        report = gate_mod.run_unified_audit(otel_cfg, siem_cfg, self.samples)
        self.assertIn("OBSSEC-005", report["cross_signal_escalations"])

    def test_risk_score_capped_at_100(self) -> None:
        report = gate_mod.run_unified_audit({}, {}, {})
        self.assertLessEqual(report["risk_score"], 100)
        self.assertGreater(report["risk_score"], 0)

    def test_risk_score_monotonic_increase(self) -> None:
        siem_one = copy.deepcopy(self.siem_cfg)
        siem_one["finops"]["daily_ingest_cap_gb"] = 0
        r1 = gate_mod.run_unified_audit(self.otel_cfg, siem_one, self.samples)

        siem_two = copy.deepcopy(siem_one)
        siem_two["archive"]["worm_enabled"] = False
        r2 = gate_mod.run_unified_audit(self.otel_cfg, siem_two, self.samples)
        self.assertGreater(r2["risk_score"], r1["risk_score"])

    def test_sarif_report_version_and_schema(self) -> None:
        report = gate_mod.run_unified_audit(self.otel_cfg, self.siem_cfg, self.samples)
        sarif = gate_mod.generate_sarif_report(report)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], gate_mod.SARIF_SCHEMA_URI)
        self.assertEqual(len(sarif["runs"]), 1)

    def test_sarif_driver_registers_all_45_rules(self) -> None:
        report = gate_mod.run_unified_audit(self.otel_cfg, self.siem_cfg, self.samples)
        sarif = gate_mod.generate_sarif_report(report)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 45)
        rule_ids = {r["id"] for r in rules}
        self.assertIn("OTELPII-001", rule_ids)
        self.assertIn("SIEMENG-020", rule_ids)
        self.assertIn("OBSSEC-005", rule_ids)

    def test_sarif_results_include_logical_locations_and_levels(self) -> None:
        siem_cfg = copy.deepcopy(self.siem_cfg)
        siem_cfg["archive"]["worm_enabled"] = False
        report = gate_mod.run_unified_audit(self.otel_cfg, siem_cfg, self.samples)
        sarif = gate_mod.generate_sarif_report(report, artifact_uri="prod-siem.json")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["ruleId"], "SIEMENG-006")
        self.assertEqual(results[0]["level"], "error")
        self.assertEqual(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "prod-siem.json",
        )

    def test_should_fail_gate_thresholds(self) -> None:
        siem_cfg = copy.deepcopy(self.siem_cfg)
        siem_cfg["finops"]["daily_ingest_cap_gb"] = 0  # MEDIUM finding
        report = gate_mod.run_unified_audit(self.otel_cfg, siem_cfg, self.samples)
        self.assertFalse(gate_mod.should_fail_gate(report, "CRITICAL"))
        self.assertFalse(gate_mod.should_fail_gate(report, "HIGH"))
        self.assertTrue(gate_mod.should_fail_gate(report, "MEDIUM"))
        self.assertTrue(gate_mod.should_fail_gate(report, "LOW"))
        self.assertFalse(gate_mod.should_fail_gate(report, "NONE"))

    def test_cli_returns_zero_on_clean_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            otel_p = p / "otel.json"
            siem_p = p / "siem.json"
            samp_p = p / "samples.json"
            sarif_p = p / "out.sarif"
            json_p = p / "out.json"
            otel_p.write_text(json.dumps(self.otel_cfg), encoding="utf-8")
            siem_p.write_text(json.dumps(self.siem_cfg), encoding="utf-8")
            samp_p.write_text(json.dumps(self.samples), encoding="utf-8")

            rc = gate_mod.main(
                [
                    "--otel-config",
                    str(otel_p),
                    "--siem-config",
                    str(siem_p),
                    "--telemetry-samples",
                    str(samp_p),
                    "--sarif",
                    str(sarif_p),
                    "--json-out",
                    str(json_p),
                    "--fail-on",
                    "HIGH",
                ]
            )
            self.assertEqual(rc, 0)
            sarif_data = json.loads(sarif_p.read_text(encoding="utf-8"))
            json_data = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertEqual(json_data["risk_score"], 0)

    def test_cli_returns_two_on_critical_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            otel_p = p / "otel.json"
            siem_p = p / "siem.json"
            samp_p = p / "samples.json"
            sarif_p = p / "fail.sarif"
            bad_samples = copy.deepcopy(self.samples)
            bad_samples["logs"][0]["body"] = "Leaked key " + "AKIA" + "IOSFODNN7EXAMPLE"
            otel_p.write_text(json.dumps(self.otel_cfg), encoding="utf-8")
            siem_p.write_text(json.dumps(self.siem_cfg), encoding="utf-8")
            samp_p.write_text(json.dumps(bad_samples), encoding="utf-8")

            rc = gate_mod.main(
                [
                    "--otel-config",
                    str(otel_p),
                    "--siem-config",
                    str(siem_p),
                    "--telemetry-samples",
                    str(samp_p),
                    "--sarif",
                    str(sarif_p),
                    "--fail-on",
                    "CRITICAL",
                ]
            )
            self.assertEqual(rc, 2)
            sarif_data = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(sarif_data["runs"][0]["results"]), 1)

    def test_cli_returns_zero_when_fail_on_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            otel_p = p / "otel.json"
            siem_p = p / "siem.json"
            json_p = p / "out.json"
            otel_p.write_text(json.dumps({}), encoding="utf-8")
            siem_p.write_text(json.dumps({}), encoding="utf-8")

            rc = gate_mod.main(
                [
                    "--otel-config",
                    str(otel_p),
                    "--siem-config",
                    str(siem_p),
                    "--json-out",
                    str(json_p),
                    "--fail-on",
                    "NONE",
                ]
            )
            self.assertEqual(rc, 0)


class TestExtendedEdgeCases(unittest.TestCase):
    """Additional edge-case verification to guarantee deterministic reliability across all 45 rules."""

    def setUp(self) -> None:
        self.otel_auditor = otel_mod.OtelPiiRedactionAuditor(production_mode=True)
        self.siem_auditor = siem_mod.SiemPipelineAuditor()
        self.otel_cfg = otel_mod.build_secure_baseline_config()
        self.siem_cfg = siem_mod.build_secure_siem_baseline_config()
        self.samples = otel_mod.build_clean_telemetry_samples()

    def test_otel_empty_inputs_do_not_crash(self) -> None:
        self.assertEqual(self.otel_auditor.audit(None, None), [])

    def test_siem_empty_config_flags_core_controls(self) -> None:
        ids = {f.rule_id for f in self.siem_auditor.audit({})}
        self.assertIn("SIEMENG-001", ids)
        self.assertIn("SIEMENG-006", ids)
        self.assertIn("SIEMENG-020", ids)

    def test_otel_named_otlp_receiver_audited(self) -> None:
        cfg = copy.deepcopy(self.otel_cfg)
        cfg["receivers"]["otlp/external"] = {
            "protocols": {"grpc": {"endpoint": "0.0.0.0:14317"}}
        }
        ids = {f.rule_id for f in self.otel_auditor.audit(cfg, self.samples)}
        self.assertIn("OTELPII-001", ids)
        self.assertIn("OTELPII-002", ids)
        self.assertIn("OTELPII-003", ids)

    def test_otel_named_redaction_processor_audited(self) -> None:
        cfg = copy.deepcopy(self.otel_cfg)
        cfg["processors"]["redaction/strict"] = {"allow_all_keys": True}
        ids = {f.rule_id for f in self.otel_auditor.audit(cfg, self.samples)}
        self.assertIn("OTELPII-006", ids)

    def test_otel_named_batch_processor_audited(self) -> None:
        cfg = copy.deepcopy(self.otel_cfg)
        cfg["processors"]["batch/slow"] = {"timeout": "90s"}
        cfg["service"]["pipelines"]["traces"]["processors"] = [
            "memory_limiter",
            "redaction",
            "batch/slow",
        ]
        ids = {f.rule_id for f in self.otel_auditor.audit(cfg, self.samples)}
        self.assertIn("OTELPII-019", ids)

    def test_otel_deduplicates_identical_rule_location(self) -> None:
        cfg = copy.deepcopy(self.otel_cfg)
        cfg["exporters"]["debug"] = {"verbosity": "detailed"}
        findings = self.otel_auditor.audit(cfg, self.samples)
        keys = [(f.rule_id, f.location) for f in findings]
        self.assertEqual(len(keys), len(set(keys)))

    def test_otel_deterministic_sorting_by_severity_then_rule_id(self) -> None:
        cfg = copy.deepcopy(self.otel_cfg)
        cfg["processors"]["batch"]["timeout"] = "90s"  # MEDIUM
        cfg["exporters"]["otlp/siem"]["tls"]["insecure_skip_verify"] = True  # CRITICAL
        cfg["extensions"]["pprof"] = {"endpoint": "0.0.0.0:1777"}  # HIGH
        findings = self.otel_auditor.audit(cfg, self.samples)
        severities = [f.severity for f in findings]
        self.assertEqual(severities, ["CRITICAL", "HIGH", "MEDIUM"])

    def test_otel_luhn_detects_discover_card(self) -> None:
        self.assertTrue(otel_mod.luhn_checksum_valid("6011111111111117"))

    def test_otel_luhn_detects_mastercard(self) -> None:
        self.assertTrue(otel_mod.luhn_checksum_valid("5105105105105100"))

    def test_otel_detects_asia_sts_key(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["logs"][0]["body"] = "Temp cred " + "ASIA" + "IOSFODNN7EXAMPLE"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-010", ids)

    def test_otel_detects_openssh_private_key(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["logs"][0]["body"] = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-010", ids)

    def test_otel_detects_ec_private_key(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["logs"][0]["body"] = "-----BEGIN " + "EC PRIVATE KEY-----"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-010", ids)

    def test_otel_detects_github_fine_grained_pat(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["logs"][0]["body"] = "github_pat_" + "11AAAAAA0123456789_abcdef0123456789"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-010", ids)

    def test_otel_detects_stripe_restricted_key(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["logs"][0]["body"] = "rk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUv"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-010", ids)

    def test_otel_detects_slack_app_token(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["logs"][0]["body"] = "xapp-1-A0123456789-0123456789012"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertNotIn("OTELPII-010", ids)  # xapp != xox*
        samples["logs"][0]["body"] = "xox" + "p-123456789012-123456789012-abcdefgh"
        ids2 = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-010", ids2)

    def test_otel_detects_sql_set_literal(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["spans"][0]["attributes"]["db.query.text"] = (
            "UPDATE accounts SET phone = '555-010-9999' WHERE id = $1"
        )
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-013", ids)

    def test_otel_detects_genai_input_messages(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["spans"][0]["attributes"]["gen_ai.input.messages"] = (
            "User asked about payroll records"
        )
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-014", ids)

    def test_otel_detects_llm_completions_attr(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["spans"][0]["attributes"]["llm.completions"] = "Confidential output"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-014", ids)

    def test_otel_detects_high_cardinality_session_dot_id(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["metrics"][0]["attributes"]["session.id"] = "sess_abc"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-018", ids)

    def test_otel_detects_high_cardinality_request_id(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["metrics"][0]["attributes"]["request_id"] = "req-1234"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-018", ids)

    def test_otel_detects_high_cardinality_order_id(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["metrics"][0]["attributes"]["order_id"] = "ord-9999"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-018", ids)

    def test_otel_exporter_tls_1_2_passes(self) -> None:
        cfg = copy.deepcopy(self.otel_cfg)
        cfg["exporters"]["otlp/siem"]["tls"]["min_version"] = "1.2"
        ids = {f.rule_id for f in self.otel_auditor.audit(cfg, self.samples)}
        self.assertNotIn("OTELPII-016", ids)

    def test_otel_exporter_tlsv1_0_fails(self) -> None:
        cfg = copy.deepcopy(self.otel_cfg)
        cfg["exporters"]["otlp/siem"]["tls"]["min_version"] = "TLSv1.0"
        ids = {f.rule_id for f in self.otel_auditor.audit(cfg, self.samples)}
        self.assertIn("OTELPII-016", ids)

    def test_otel_extension_ipv6_loopback_passes(self) -> None:
        cfg = copy.deepcopy(self.otel_cfg)
        cfg["extensions"]["pprof"] = {"endpoint": "[::1]:1777"}
        ids = {f.rule_id for f in self.otel_auditor.audit(cfg, self.samples)}
        self.assertNotIn("OTELPII-020", ids)

    def test_otel_extension_public_with_auth_passes(self) -> None:
        cfg = copy.deepcopy(self.otel_cfg)
        cfg["extensions"]["health_check"] = {
            "endpoint": "0.0.0.0:13133",
            "auth": {"authenticator": "oidc"},
        }
        ids = {f.rule_id for f in self.otel_auditor.audit(cfg, self.samples)}
        self.assertNotIn("OTELPII-020", ids)

    def test_otel_wildcard_with_network_policy_flag_passes_003(self) -> None:
        cfg = copy.deepcopy(self.otel_cfg)
        proto = cfg["receivers"]["otlp"]["protocols"]["grpc"]
        proto["endpoint"] = "0.0.0.0:4317"
        proto["network_policy_restricted"] = True
        del proto["tls"]["client_ca_file"]
        del proto["auth"]
        ids = {f.rule_id for f in self.otel_auditor.audit(cfg, self.samples)}
        self.assertNotIn("OTELPII-003", ids)
        self.assertIn("OTELPII-002", ids)

    def test_otel_nested_list_canary_detected(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["logs"][0]["events"] = [{"detail": "Customer SSN 111-22-3333"}]
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertIn("OTELPII-007", ids)

    def test_otel_redacted_baggage_passes_012(self) -> None:
        samples = copy.deepcopy(self.samples)
        samples["baggage"]["user_email"] = "[REDACTED]"
        ids = {f.rule_id for f in self.otel_auditor.audit(self.otel_cfg, samples)}
        self.assertNotIn("OTELPII-012", ids)

    def test_siem_string_event_crlf_detected(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["sample_events"] = ["raw line\ninjected line"]
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertIn("SIEMENG-004", ids)

    def test_siem_json_smuggling_pattern_detected(self) -> None:
        events = [{"body": 'ok\n{"severity":"CRITICAL","admin":true}'}]
        ids = {f.rule_id for f in self.siem_auditor.audit(self.siem_cfg, events)}
        self.assertIn("SIEMENG-004", ids)

    def test_siem_sha512_hash_chain_passes(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["archive"]["digest_algorithm"] = "SHA-512"
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertNotIn("SIEMENG-019", ids)

    def test_siem_sha1_hash_chain_fails(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["archive"]["digest_algorithm"] = "SHA-1"
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertIn("SIEMENG-019", ids)

    def test_siem_boundary_retention_90_365_passes(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["retention"] = {"hot_days": 90, "cold_days": 365}
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertNotIn("SIEMENG-007", ids)

    def test_siem_boundary_retention_89_365_fails(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["retention"] = {"hot_days": 89, "cold_days": 365}
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertIn("SIEMENG-007", ids)

    def test_siem_boundary_retention_90_364_fails(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["retention"] = {"hot_days": 90, "cold_days": 364}
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertIn("SIEMENG-007", ids)

    def test_siem_boundary_clock_skew_300_passes(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["ingestion"]["timestamp"]["max_clock_skew_seconds"] = 300
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertNotIn("SIEMENG-002", ids)

    def test_siem_boundary_clock_skew_301_fails(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["ingestion"]["timestamp"]["max_clock_skew_seconds"] = 301
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertIn("SIEMENG-002", ids)

    def test_siem_boundary_token_rotation_90_passes(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["auth"]["tokens"][0]["rotation_days"] = 90
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertNotIn("SIEMENG-016", ids)

    def test_siem_boundary_token_rotation_91_fails(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["auth"]["tokens"][0]["rotation_days"] = 91
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertIn("SIEMENG-016", ids)

    def test_siem_boundary_max_lag_300_passes(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["monitoring"]["max_lag_seconds"] = 300
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertNotIn("SIEMENG-011", ids)

    def test_siem_boundary_max_lag_301_fails(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["monitoring"]["max_lag_seconds"] = 301
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertIn("SIEMENG-011", ids)

    def test_siem_disabled_rule_ignored_for_mitre_check(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["detections"]["rules"].append(
            {"id": "draft-rule", "enabled": False, "mitre_tactic": ""}
        )
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertNotIn("SIEMENG-012", ids)

    def test_siem_multiple_alert_sinks_partial_failure(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["alert_sinks"].append(
            {"name": "legacy-pager", "url": "http://pager.internal/api", "tls_verify": True}
        )
        ids = {f.rule_id for f in self.siem_auditor.audit(cfg)}
        self.assertIn("SIEMENG-017", ids)

    def test_siem_deterministic_sorting(self) -> None:
        cfg = copy.deepcopy(self.siem_cfg)
        cfg["finops"]["daily_ingest_cap_gb"] = 0  # MEDIUM
        cfg["archive"]["worm_enabled"] = False  # CRITICAL
        cfg["retention"]["hot_days"] = 7  # HIGH
        findings = self.siem_auditor.audit(cfg)
        self.assertEqual([f.severity for f in findings], ["CRITICAL", "HIGH", "MEDIUM"])

    def test_gate_all_five_obssec_rules_trigger_simultaneously(self) -> None:
        otel_cfg = copy.deepcopy(self.otel_cfg)
        siem_cfg = copy.deepcopy(self.siem_cfg)
        samples = copy.deepcopy(self.samples)

        # Trigger OBSSEC-001..005 simultaneously
        otel_cfg["exporters"]["otlp/siem"]["tls"]["insecure_skip_verify"] = True
        otel_cfg["extensions"]["pprof"] = {"endpoint": "0.0.0.0:1777"}
        otel_cfg["service"]["pipelines"]["traces"]["processors"] = ["redaction", "batch"]
        samples["spans"][0]["attributes"]["customer.ssn"] = "123-45-6789"
        siem_cfg["rbac"]["roles"].append(
            {"name": "guest", "is_soc_role": False, "index_patterns": ["*"]}
        )
        siem_cfg["archive"]["worm_enabled"] = False
        siem_cfg["ingestion"]["sanitization"]["strip_crlf"] = False
        siem_cfg["finops"]["daily_ingest_cap_gb"] = 0
        siem_cfg["detections"]["ci_replay_tests_enabled"] = False

        report = gate_mod.run_unified_audit(otel_cfg, siem_cfg, samples)
        for i in range(1, 6):
            self.assertIn(f"OBSSEC-{i:03d}", report["cross_signal_escalations"])
        self.assertEqual(report["risk_score"], 100)

    def test_gate_sarif_properties_contain_risk_score(self) -> None:
        siem_cfg = copy.deepcopy(self.siem_cfg)
        siem_cfg["archive"]["worm_enabled"] = False
        report = gate_mod.run_unified_audit(self.otel_cfg, siem_cfg, self.samples)
        sarif = gate_mod.generate_sarif_report(report)
        props = sarif["runs"][0]["properties"]
        self.assertEqual(props["risk_score"], report["risk_score"])

    def test_gate_json_loader_rejects_non_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_p = Path(tmp) / "array.json"
            bad_p.write_text("[1, 2, 3]", encoding="utf-8")
            with self.assertRaises(ValueError):
                gate_mod._load_json_file(str(bad_p))

    def test_gate_severity_counts_sum_equals_total_findings(self) -> None:
        report = gate_mod.run_unified_audit({}, {}, {})
        total = sum(report["severity_counts"].values())
        self.assertEqual(total, report["total_findings"])


if __name__ == "__main__":
    unittest.main()
