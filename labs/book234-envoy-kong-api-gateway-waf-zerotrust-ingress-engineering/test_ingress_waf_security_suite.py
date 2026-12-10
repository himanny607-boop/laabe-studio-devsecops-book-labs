#!/usr/bin/env python3
"""
Comprehensive Zero-Dependency Test Suite for Book234_EN Security Toolkit.

Covers:
  - All 15 Envoy/Kong rules (EKG-001..EKG-015) positive, negative & edge cases
  - Token-bucket burst calculator `compute_token_bucket_burst()` (tool_311 parity)
  - All 15 Cloud WAF/JWT/Header rules (WAF-001..WAF-015) positive, negative & edge cases
  - JWT header structural attack inspector `inspect_jwt_token_header()`
  - All 15 Kubernetes Ingress/Gateway/NetPol/HPA rules (ING-001..ING-015) positive & negative cases
  - HPA & Cluster Autoscaler Economic-DoS cost modeler `model_hpa_burst_cost()` (tool_313 parity)
  - All 6 Cross-Plane Kill Chains (IW-KC01..IW-KC06)
  - OASIS SARIF 2.1.0 schema & 51-rule catalog completeness
  - Fail-closed CLI exit codes (0 vs 2), JSON output, SARIF file output
  - AST pure Python standard-library check & zero .pyc / __pycache__ enforcement
"""

from __future__ import annotations

import ast
import base64
import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import cloud_waf_jwt_policy_auditor as waf_mod
import envoy_kong_gateway_auditor as ekg_mod
import k8s_ingress_hpa_resilience_auditor as ing_mod
import unified_ingress_waf_sarif_gate as gate_mod


def _make_jwt(header_obj: dict, payload_obj: dict | None = None, sig: str = "sig") -> str:
    h = base64.urlsafe_b64encode(json.dumps(header_obj).encode("utf-8")).decode("ascii").rstrip("=")
    p = base64.urlsafe_b64encode(json.dumps(payload_obj or {"sub": "u1"}).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{h}.{p}.{sig}"


class TestEnvoyKongGatewayAuditor(unittest.TestCase):
    """Pillar I tests: EKG-001..EKG-015 & Token-Bucket Burst Calculator."""

    def setUp(self) -> None:
        self.cfg = ekg_mod.build_hardened_reference_config()

    def _rule_ids(self, cfg: dict) -> set[str]:
        return {f.rule_id for f in ekg_mod.audit_envoy_kong_config(cfg)}

    def test_001_reference_config_zero_findings(self) -> None:
        self.assertEqual(ekg_mod.audit_envoy_kong_config(self.cfg), [])

    def test_002_catalog_has_exactly_15_rules(self) -> None:
        self.assertEqual(len(ekg_mod.RULE_CATALOG), 15)

    def test_003_ekg001_plaintext_envoy_listener_triggers(self) -> None:
        self.cfg["listeners"][1]["https_redirect"] = False
        self.assertIn("EKG-001", self._rule_ids(self.cfg))

    def test_004_ekg001_https_redirect_passes(self) -> None:
        self.cfg["listeners"][1]["https_redirect"] = True
        self.assertNotIn("EKG-001", self._rule_ids(self.cfg))

    def test_005_ekg001_kong_http_route_without_redirect_triggers(self) -> None:
        kong_cfg = copy.deepcopy(self.cfg)
        kong_cfg["listeners"] = []
        kong_cfg["kong_routes"] = [{"name": "api-v1", "protocols": ["http", "https"]}]
        self.assertIn("EKG-001", self._rule_ids(kong_cfg))

    def test_006_ekg001_kong_http_route_with_308_redirect_passes(self) -> None:
        kong_cfg = copy.deepcopy(self.cfg)
        kong_cfg["listeners"] = []
        kong_cfg["kong_routes"] = [
            {"name": "api-v1", "protocols": ["http", "https"], "https_redirect_status_code": 308}
        ]
        self.assertNotIn("EKG-001", self._rule_ids(kong_cfg))

    def test_007_ekg002_tls_1_0_triggers(self) -> None:
        self.cfg["listeners"][0]["tls"]["min_version"] = "TLSv1_0"
        self.assertIn("EKG-002", self._rule_ids(self.cfg))

    def test_008_ekg002_tls_1_1_triggers(self) -> None:
        self.cfg["listeners"][0]["tls"]["min_version"] = "TLSv1_1"
        self.assertIn("EKG-002", self._rule_ids(self.cfg))

    def test_009_ekg002_weak_cbc_cipher_triggers(self) -> None:
        self.cfg["listeners"][0]["tls"]["cipher_suites"].append("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")
        self.assertIn("EKG-002", self._rule_ids(self.cfg))

    def test_010_ekg002_weak_rc4_cipher_triggers(self) -> None:
        self.cfg["listeners"][0]["tls"]["cipher_suites"].append("TLS_RSA_WITH_RC4_128_SHA")
        self.assertIn("EKG-002", self._rule_ids(self.cfg))

    def test_011_ekg002_tls_1_2_aead_passes(self) -> None:
        self.cfg["listeners"][0]["tls"]["min_version"] = "TLSv1_2"
        self.cfg["listeners"][0]["tls"]["cipher_suites"] = ["ECDHE-ECDSA-AES256-GCM-SHA384"]
        self.assertNotIn("EKG-002", self._rule_ids(self.cfg))

    def test_012_ekg003_upstream_mtls_disabled_triggers(self) -> None:
        self.cfg["clusters"][0]["mtls"]["enabled"] = False
        self.assertIn("EKG-003", self._rule_ids(self.cfg))

    def test_013_ekg003_upstream_mtls_missing_client_cert_triggers(self) -> None:
        self.cfg["clusters"][0]["mtls"]["client_cert"] = ""
        self.assertIn("EKG-003", self._rule_ids(self.cfg))

    def test_014_ekg003_non_sensitive_cluster_exempt(self) -> None:
        self.cfg["clusters"][0]["sensitive"] = False
        self.cfg["clusters"][0]["mtls"]["enabled"] = False
        self.assertNotIn("EKG-003", self._rule_ids(self.cfg))

    def test_015_ekg004_missing_san_pinning_triggers(self) -> None:
        self.cfg["clusters"][0]["mtls"]["match_typed_subject_alt_names"] = []
        self.assertIn("EKG-004", self._rule_ids(self.cfg))

    def test_016_ekg004_verify_subject_alt_names_key_passes(self) -> None:
        del self.cfg["clusters"][0]["mtls"]["match_typed_subject_alt_names"]
        self.cfg["clusters"][0]["mtls"]["verify_subject_alt_names"] = ["payments.prod.svc"]
        self.assertNotIn("EKG-004", self._rule_ids(self.cfg))

    def test_017_ekg005_normalize_path_false_triggers(self) -> None:
        self.cfg["http_connection_manager"]["normalize_path"] = False
        self.assertIn("EKG-005", self._rule_ids(self.cfg))

    def test_018_ekg005_merge_slashes_false_triggers(self) -> None:
        self.cfg["http_connection_manager"]["merge_slashes"] = False
        self.assertIn("EKG-005", self._rule_ids(self.cfg))

    def test_019_ekg005_keep_unchanged_escaped_slashes_triggers(self) -> None:
        self.cfg["http_connection_manager"]["path_with_escaped_slashes_action"] = "KEEP_UNCHANGED"
        self.assertIn("EKG-005", self._rule_ids(self.cfg))

    def test_020_ekg005_unescape_and_redirect_passes(self) -> None:
        self.cfg["http_connection_manager"]["path_with_escaped_slashes_action"] = "UNESCAPE_AND_REDIRECT"
        self.assertNotIn("EKG-005", self._rule_ids(self.cfg))

    def test_021_ekg006_use_remote_address_false_triggers(self) -> None:
        self.cfg["http_connection_manager"]["use_remote_address"] = False
        self.assertIn("EKG-006", self._rule_ids(self.cfg))

    def test_022_ekg006_skip_xff_append_true_triggers(self) -> None:
        self.cfg["http_connection_manager"]["skip_xff_append"] = True
        self.assertIn("EKG-006", self._rule_ids(self.cfg))

    def test_023_ekg006_wildcard_trusted_ips_triggers(self) -> None:
        self.cfg["http_connection_manager"]["trusted_ips"] = ["0.0.0.0/0"]
        self.assertIn("EKG-006", self._rule_ids(self.cfg))

    def test_024_ekg006_negative_xff_hops_triggers(self) -> None:
        self.cfg["http_connection_manager"]["xff_num_trusted_hops"] = -1
        self.assertIn("EKG-006", self._rule_ids(self.cfg))

    def test_025_ekg007_admin_bound_0000_triggers(self) -> None:
        self.cfg["admin"]["address"] = "0.0.0.0"
        self.assertIn("EKG-007", self._rule_ids(self.cfg))

    def test_026_ekg007_admin_private_ip_without_auth_triggers(self) -> None:
        self.cfg["admin"]["address"] = "10.0.0.5"
        self.cfg["admin"]["mtls_required"] = False
        self.cfg["admin"]["rbac_enabled"] = False
        self.assertIn("EKG-007", self._rule_ids(self.cfg))

    def test_027_ekg007_admin_private_ip_with_mtls_passes(self) -> None:
        self.cfg["admin"]["address"] = "10.0.0.5"
        self.cfg["admin"]["mtls_required"] = True
        self.assertNotIn("EKG-007", self._rule_ids(self.cfg))

    def test_028_ekg007_admin_ipv6_loopback_passes(self) -> None:
        self.cfg["admin"]["address"] = "::1"
        self.assertNotIn("EKG-007", self._rule_ids(self.cfg))

    def test_029_ekg008_rate_limit_disabled_triggers(self) -> None:
        self.cfg["rate_limit"]["enabled"] = False
        self.assertIn("EKG-008", self._rule_ids(self.cfg))

    def test_030_ekg008_rate_limit_missing_triggers(self) -> None:
        del self.cfg["rate_limit"]
        self.assertIn("EKG-008", self._rule_ids(self.cfg))

    def test_031_ekg009_burst_ratio_over_5x_triggers(self) -> None:
        self.cfg["rate_limit"]["tokens_per_fill"] = 100
        self.cfg["rate_limit"]["max_tokens"] = 600
        self.assertIn("EKG-009", self._rule_ids(self.cfg))

    def test_032_ekg009_burst_ratio_exactly_5x_passes(self) -> None:
        self.cfg["rate_limit"]["tokens_per_fill"] = 100
        self.cfg["rate_limit"]["max_tokens"] = 500
        self.assertNotIn("EKG-009", self._rule_ids(self.cfg))

    def test_033_ekg009_zero_max_tokens_triggers(self) -> None:
        self.cfg["rate_limit"]["max_tokens"] = 0
        self.assertIn("EKG-009", self._rule_ids(self.cfg))

    def test_034_ekg010_missing_circuit_breakers_triggers(self) -> None:
        del self.cfg["clusters"][0]["circuit_breakers"]
        self.assertIn("EKG-010", self._rule_ids(self.cfg))

    def test_035_ekg010_excessive_retries_triggers(self) -> None:
        self.cfg["clusters"][0]["circuit_breakers"]["max_retries"] = 10
        self.assertIn("EKG-010", self._rule_ids(self.cfg))

    def test_036_ekg010_missing_max_pending_triggers(self) -> None:
        self.cfg["clusters"][0]["circuit_breakers"]["max_pending_requests"] = 0
        self.assertIn("EKG-010", self._rule_ids(self.cfg))

    def test_037_ekg011_zero_request_timeout_triggers(self) -> None:
        self.cfg["http_connection_manager"]["request_timeout"] = "0s"
        self.assertIn("EKG-011", self._rule_ids(self.cfg))

    def test_038_ekg011_excessive_request_timeout_triggers(self) -> None:
        self.cfg["http_connection_manager"]["request_timeout"] = "120s"
        self.assertIn("EKG-011", self._rule_ids(self.cfg))

    def test_039_ekg011_missing_stream_idle_timeout_triggers(self) -> None:
        del self.cfg["http_connection_manager"]["stream_idle_timeout"]
        self.assertIn("EKG-011", self._rule_ids(self.cfg))

    def test_040_ekg011_millisecond_timeout_parses_cleanly(self) -> None:
        self.cfg["http_connection_manager"]["request_timeout"] = "5000ms"
        self.cfg["http_connection_manager"]["stream_idle_timeout"] = "15000ms"
        self.assertNotIn("EKG-011", self._rule_ids(self.cfg))

    def test_041_ekg012_missing_outlier_detection_triggers(self) -> None:
        del self.cfg["clusters"][0]["outlier_detection"]
        self.assertIn("EKG-012", self._rule_ids(self.cfg))

    def test_042_ekg012_disabled_outlier_detection_triggers(self) -> None:
        self.cfg["clusters"][0]["outlier_detection"]["enabled"] = False
        self.assertIn("EKG-012", self._rule_ids(self.cfg))

    def test_043_ekg012_kong_passive_healthcheck_passes(self) -> None:
        del self.cfg["clusters"][0]["outlier_detection"]
        self.cfg["clusters"][0]["passive_healthcheck"] = {"enabled": True}
        self.assertNotIn("EKG-012", self._rule_ids(self.cfg))

    def test_044_ekg013_wildcard_cors_with_credentials_triggers(self) -> None:
        self.cfg["cors"] = {"allow_origins": ["*"], "allow_credentials": True}
        self.assertIn("EKG-013", self._rule_ids(self.cfg))

    def test_045_ekg013_wildcard_only_cors_triggers(self) -> None:
        self.cfg["cors"] = {"allow_origins": ["*"], "allow_credentials": False}
        self.assertIn("EKG-013", self._rule_ids(self.cfg))

    def test_046_ekg013_explicit_origin_cors_passes(self) -> None:
        self.cfg["cors"] = {"allow_origins": ["https://portal.laabe.example"], "allow_credentials": True}
        self.assertNotIn("EKG-013", self._rule_ids(self.cfg))

    def test_047_ekg014_overwrite_server_banner_without_removal_triggers(self) -> None:
        self.cfg["http_connection_manager"]["server_header_transformation"] = "OVERWRITE"
        self.cfg["http_connection_manager"]["response_headers_to_remove"] = []
        self.assertIn("EKG-014", self._rule_ids(self.cfg))

    def test_048_ekg014_expose_debug_headers_triggers(self) -> None:
        self.cfg["http_connection_manager"]["expose_envoy_debug_headers"] = True
        self.assertIn("EKG-014", self._rule_ids(self.cfg))

    def test_049_ekg015_access_log_disabled_triggers(self) -> None:
        self.cfg["access_log"]["enabled"] = False
        self.assertIn("EKG-015", self._rule_ids(self.cfg))

    def test_050_ekg015_access_log_text_format_triggers(self) -> None:
        self.cfg["access_log"]["format"] = "text"
        self.assertIn("EKG-015", self._rule_ids(self.cfg))

    def test_051_ekg015_unredacted_authorization_header_triggers(self) -> None:
        self.cfg["access_log"]["logged_headers"].append("Authorization")
        self.cfg["access_log"]["redacted_headers"] = ["cookie"]
        self.assertIn("EKG-015", self._rule_ids(self.cfg))

    def test_052_ekg015_redacted_authorization_header_passes(self) -> None:
        self.cfg["access_log"]["logged_headers"].append("Authorization")
        self.cfg["access_log"]["redacted_headers"] = ["authorization", "cookie"]
        self.assertNotIn("EKG-015", self._rule_ids(self.cfg))

    def test_053_duration_parser_handles_minutes_and_hours(self) -> None:
        self.assertEqual(ekg_mod._parse_duration_seconds("2m"), 120.0)
        self.assertEqual(ekg_mod._parse_duration_seconds("1h"), 3600.0)
        self.assertIsNone(ekg_mod._parse_duration_seconds("invalid"))

    def test_054_should_fail_severity_threshold_logic(self) -> None:
        self.cfg["clusters"][0]["outlier_detection"]["enabled"] = False
        findings = ekg_mod.audit_envoy_kong_config(self.cfg)
        self.assertFalse(ekg_mod.should_fail(findings, "HIGH"))
        self.assertTrue(ekg_mod.should_fail(findings, "MEDIUM"))

    def test_055_finding_to_dict_has_ls141_ref(self) -> None:
        self.cfg["admin"]["address"] = "0.0.0.0"
        f = ekg_mod.audit_envoy_kong_config(self.cfg)[0].to_dict()
        self.assertEqual(f["ls141_ref"], "GW007")


class TestTokenBucketBurstCalculator(unittest.TestCase):
    """tool_311 parity tests for `compute_token_bucket_burst()`."""

    def test_056_healthy_low_risk_profile(self) -> None:
        r = ekg_mod.compute_token_bucket_burst(200, 1.0, 400, 300.0, 10.0, 1000.0)
        self.assertEqual(r.sustained_rps, 200.0)
        self.assertEqual(r.burst_multiplier, 2.0)
        self.assertFalse(r.downstream_overload)
        self.assertEqual(r.risk_tier, "LOW")

    def test_057_medium_risk_utilization_band(self) -> None:
        r = ekg_mod.compute_token_bucket_burst(200, 1.0, 600, 700.0, 5.0, 800.0)
        self.assertFalse(r.downstream_overload)
        self.assertEqual(r.risk_tier, "MEDIUM")

    def test_058_high_risk_moderate_overload(self) -> None:
        r = ekg_mod.compute_token_bucket_burst(200, 1.0, 600, 1000.0, 10.0, 650.0)
        self.assertTrue(r.downstream_overload)
        self.assertEqual(r.risk_tier, "HIGH")
        self.assertGreater(r.queue_drain_seconds, 0.0)

    def test_059_critical_risk_severe_burst_overload(self) -> None:
        r = ekg_mod.compute_token_bucket_burst(100, 1.0, 800, 2000.0, 10.0, 500.0)
        self.assertTrue(r.downstream_overload)
        self.assertEqual(r.burst_multiplier, 8.0)
        self.assertEqual(r.risk_tier, "CRITICAL")

    def test_060_retry_multiplier_amplifies_downstream_load(self) -> None:
        r1 = ekg_mod.compute_token_bucket_burst(200, 1.0, 400, 500.0, 10.0, 600.0, retry_multiplier=1.0)
        r2 = ekg_mod.compute_token_bucket_burst(200, 1.0, 400, 500.0, 10.0, 600.0, retry_multiplier=2.0)
        self.assertFalse(r1.downstream_overload)
        self.assertTrue(r2.downstream_overload)

    def test_061_zero_spike_rps_zero_rejections(self) -> None:
        r = ekg_mod.compute_token_bucket_burst(100, 1.0, 200, 0.0, 10.0, 500.0)
        self.assertEqual(r.total_incoming_requests, 0)
        self.assertEqual(r.rejection_rate_pct, 0.0)

    def test_062_subsecond_fill_interval_math(self) -> None:
        r = ekg_mod.compute_token_bucket_burst(50, 0.5, 200, 300.0, 5.0, 1000.0)
        self.assertEqual(r.sustained_rps, 100.0)
        self.assertEqual(r.accepted_requests, 700)
        self.assertEqual(r.rejected_requests, 800)

    def test_063_invalid_tokens_per_fill_raises(self) -> None:
        with self.assertRaises(ValueError):
            ekg_mod.compute_token_bucket_burst(0, 1.0, 100, 100.0, 5.0, 200.0)

    def test_064_invalid_fill_interval_raises(self) -> None:
        with self.assertRaises(ValueError):
            ekg_mod.compute_token_bucket_burst(100, 0.0, 100, 100.0, 5.0, 200.0)

    def test_065_invalid_max_tokens_raises(self) -> None:
        with self.assertRaises(ValueError):
            ekg_mod.compute_token_bucket_burst(100, 1.0, -5, 100.0, 5.0, 200.0)

    def test_066_negative_spike_rps_raises(self) -> None:
        with self.assertRaises(ValueError):
            ekg_mod.compute_token_bucket_burst(100, 1.0, 200, -10.0, 5.0, 200.0)

    def test_067_invalid_spike_duration_raises(self) -> None:
        with self.assertRaises(ValueError):
            ekg_mod.compute_token_bucket_burst(100, 1.0, 200, 100.0, 0.0, 200.0)

    def test_068_invalid_downstream_max_rps_raises(self) -> None:
        with self.assertRaises(ValueError):
            ekg_mod.compute_token_bucket_burst(100, 1.0, 200, 100.0, 5.0, 0.0)

    def test_069_invalid_retry_multiplier_raises(self) -> None:
        with self.assertRaises(ValueError):
            ekg_mod.compute_token_bucket_burst(100, 1.0, 200, 100.0, 5.0, 200.0, retry_multiplier=0.5)

    def test_070_report_to_dict_serializable(self) -> None:
        r = ekg_mod.compute_token_bucket_burst(100, 1.0, 300, 500.0, 10.0, 600.0)
        raw = json.dumps(r.to_dict())
        self.assertIn("burst_multiplier", raw)


class TestCloudWafJwtPolicyAuditor(unittest.TestCase):
    """Pillar II tests: WAF-001..WAF-015 & JWT Header Structural Inspector."""

    def setUp(self) -> None:
        self.cfg = waf_mod.build_hardened_reference_waf_config()

    def _rule_ids(self, cfg: dict) -> set[str]:
        return {f.rule_id for f in waf_mod.audit_waf_jwt_policy(cfg)}

    def test_071_reference_waf_config_zero_findings(self) -> None:
        self.assertEqual(waf_mod.audit_waf_jwt_policy(self.cfg), [])

    def test_072_catalog_has_exactly_15_rules(self) -> None:
        self.assertEqual(len(waf_mod.RULE_CATALOG), 15)

    def test_073_waf001_count_mode_triggers(self) -> None:
        self.cfg["waf"]["mode"] = "COUNT"
        self.assertIn("WAF-001", self._rule_ids(self.cfg))

    def test_074_waf001_detection_only_modsecurity_triggers(self) -> None:
        self.cfg["waf"]["provider"] = "modsecurity"
        self.cfg["waf"]["mode"] = "DetectionOnly"
        self.assertIn("WAF-001", self._rule_ids(self.cfg))

    def test_075_waf001_managed_rule_override_count_triggers(self) -> None:
        self.cfg["waf"]["managed_rule_groups"][0]["override_action"] = "COUNT"
        self.assertIn("WAF-001", self._rule_ids(self.cfg))

    def test_076_waf002_missing_crs_triggers(self) -> None:
        self.cfg["waf"]["owasp_crs_enabled"] = False
        self.cfg["waf"]["managed_rule_groups"] = []
        self.assertIn("WAF-002", self._rule_ids(self.cfg))

    def test_077_waf002_lax_anomaly_threshold_triggers(self) -> None:
        self.cfg["waf"]["crs_anomaly_threshold"] = 25
        self.assertIn("WAF-002", self._rule_ids(self.cfg))

    def test_078_waf002_cloudflare_managed_ruleset_passes(self) -> None:
        self.cfg["waf"]["provider"] = "cloudflare"
        self.cfg["waf"]["owasp_crs_enabled"] = False
        self.cfg["waf"]["managed_rule_groups"] = [{"name": "Cloudflare_Managed_Ruleset", "override_action": "NONE"}]
        self.assertNotIn("WAF-002", self._rule_ids(self.cfg))

    def test_079_waf003_oversize_body_continue_triggers(self) -> None:
        self.cfg["waf"]["oversize_body_handling"] = "CONTINUE"
        self.assertIn("WAF-003", self._rule_ids(self.cfg))

    def test_080_waf003_oversize_header_no_match_triggers(self) -> None:
        self.cfg["waf"]["oversize_header_handling"] = "NO_MATCH"
        self.assertIn("WAF-003", self._rule_ids(self.cfg))

    def test_081_waf004_body_inspection_off_triggers(self) -> None:
        self.cfg["waf"]["inspect_request_body"] = False
        self.assertIn("WAF-004", self._rule_ids(self.cfg))

    def test_082_waf004_json_inspection_off_triggers(self) -> None:
        self.cfg["waf"]["inspect_json_body"] = False
        self.assertIn("WAF-004", self._rule_ids(self.cfg))

    def test_083_waf005_rate_based_rule_disabled_triggers(self) -> None:
        self.cfg["waf"]["rate_based_rule"]["enabled"] = False
        self.assertIn("WAF-005", self._rule_ids(self.cfg))

    def test_084_waf005_rate_based_limit_excessive_triggers(self) -> None:
        self.cfg["waf"]["rate_based_rule"]["limit_per_5min"] = 50000
        self.assertIn("WAF-005", self._rule_ids(self.cfg))

    def test_085_waf005_rate_based_limit_10000_boundary_passes(self) -> None:
        self.cfg["waf"]["rate_based_rule"]["limit_per_5min"] = 10000
        self.assertNotIn("WAF-005", self._rule_ids(self.cfg))

    def test_086_waf006_bot_control_disabled_triggers(self) -> None:
        self.cfg["waf"]["bot_control"]["enabled"] = False
        self.assertIn("WAF-006", self._rule_ids(self.cfg))

    def test_087_waf007_0000_bypass_cidr_triggers(self) -> None:
        self.cfg["waf"]["bypass_ip_cidrs"] = ["0.0.0.0/0"]
        self.assertIn("WAF-007", self._rule_ids(self.cfg))

    def test_088_waf007_slash8_bypass_cidr_triggers(self) -> None:
        self.cfg["waf"]["bypass_ip_cidrs"] = ["10.0.0.0/8"]
        self.assertIn("WAF-007", self._rule_ids(self.cfg))

    def test_089_waf007_static_bypass_header_triggers(self) -> None:
        self.cfg["waf"]["bypass_headers"] = ["X-Bypass-WAF"]
        self.assertIn("WAF-007", self._rule_ids(self.cfg))

    def test_090_waf007_narrow_slash32_cidr_passes(self) -> None:
        self.cfg["waf"]["bypass_ip_cidrs"] = ["198.51.100.10/32"]
        self.assertNotIn("WAF-007", self._rule_ids(self.cfg))

    def test_091_waf008_jwt_alg_none_triggers(self) -> None:
        self.cfg["jwt"]["allowed_algorithms"] = ["RS256", "none"]
        self.assertIn("WAF-008", self._rule_ids(self.cfg))

    def test_092_waf008_jwt_empty_algorithms_triggers(self) -> None:
        self.cfg["jwt"]["allowed_algorithms"] = []
        self.assertIn("WAF-008", self._rule_ids(self.cfg))

    def test_093_waf008_jwt_key_confusion_hs256_rs256_triggers(self) -> None:
        self.cfg["jwt"]["allowed_algorithms"] = ["RS256", "HS256"]
        self.assertIn("WAF-008", self._rule_ids(self.cfg))

    def test_094_waf008_jwt_eddsa_only_passes(self) -> None:
        self.cfg["jwt"]["allowed_algorithms"] = ["EdDSA"]
        self.assertNotIn("WAF-008", self._rule_ids(self.cfg))

    def test_095_waf009_verify_signature_false_triggers(self) -> None:
        self.cfg["jwt"]["verify_signature"] = False
        self.assertIn("WAF-009", self._rule_ids(self.cfg))

    def test_096_waf009_require_exp_false_triggers(self) -> None:
        self.cfg["jwt"]["require_exp"] = False
        self.assertIn("WAF-009", self._rule_ids(self.cfg))

    def test_097_waf009_missing_issuer_triggers(self) -> None:
        self.cfg["jwt"]["issuer"] = ""
        self.assertIn("WAF-009", self._rule_ids(self.cfg))

    def test_098_waf009_missing_audience_triggers(self) -> None:
        self.cfg["jwt"]["audience"] = ""
        self.assertIn("WAF-009", self._rule_ids(self.cfg))

    def test_099_waf009_excessive_clock_skew_triggers(self) -> None:
        self.cfg["jwt"]["clock_skew_seconds"] = 300
        self.assertIn("WAF-009", self._rule_ids(self.cfg))

    def test_100_waf008_waf009_missing_jwt_section_triggers_both(self) -> None:
        self.cfg["jwt"] = {}
        ids = self._rule_ids(self.cfg)
        self.assertIn("WAF-008", ids)
        self.assertIn("WAF-009", ids)

    def test_101_waf010_http_jwks_uri_triggers(self) -> None:
        self.cfg["jwt"]["jwks_uri"] = "http://auth.laabe.example/.well-known/jwks.json"
        self.assertIn("WAF-010", self._rule_ids(self.cfg))

    def test_102_waf010_allow_jku_header_triggers(self) -> None:
        self.cfg["jwt"]["allow_jku_header"] = True
        self.assertIn("WAF-010", self._rule_ids(self.cfg))

    def test_103_waf010_allow_embedded_jwk_triggers(self) -> None:
        self.cfg["jwt"]["allow_embedded_jwk"] = True
        self.assertIn("WAF-010", self._rule_ids(self.cfg))

    def test_104_waf010_cache_ttl_too_short_triggers(self) -> None:
        self.cfg["jwt"]["jwks_cache_ttl_seconds"] = 10
        self.assertIn("WAF-010", self._rule_ids(self.cfg))

    def test_105_waf011_missing_hsts_triggers(self) -> None:
        del self.cfg["response_headers"]["Strict-Transport-Security"]
        self.assertIn("WAF-011", self._rule_ids(self.cfg))

    def test_106_waf011_short_hsts_max_age_triggers(self) -> None:
        self.cfg["response_headers"]["Strict-Transport-Security"] = "max-age=86400; includeSubDomains"
        self.assertIn("WAF-011", self._rule_ids(self.cfg))

    def test_107_waf011_hsts_without_includesubdomains_triggers(self) -> None:
        self.cfg["response_headers"]["Strict-Transport-Security"] = "max-age=31536000"
        self.assertIn("WAF-011", self._rule_ids(self.cfg))

    def test_108_waf012_missing_csp_triggers(self) -> None:
        del self.cfg["response_headers"]["Content-Security-Policy"]
        self.assertIn("WAF-012", self._rule_ids(self.cfg))

    def test_109_waf012_csp_unsafe_inline_triggers(self) -> None:
        self.cfg["response_headers"]["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'"
        self.assertIn("WAF-012", self._rule_ids(self.cfg))

    def test_110_waf012_csp_unsafe_eval_triggers(self) -> None:
        self.cfg["response_headers"]["Content-Security-Policy"] = "script-src 'self' 'unsafe-eval'"
        self.assertIn("WAF-012", self._rule_ids(self.cfg))

    def test_111_waf012_csp_wildcard_script_src_triggers(self) -> None:
        self.cfg["response_headers"]["Content-Security-Policy"] = "script-src *"
        self.assertIn("WAF-012", self._rule_ids(self.cfg))

    def test_112_waf013_missing_nosniff_triggers(self) -> None:
        del self.cfg["response_headers"]["X-Content-Type-Options"]
        self.assertIn("WAF-013", self._rule_ids(self.cfg))

    def test_113_waf013_missing_xfo_and_frame_ancestors_triggers(self) -> None:
        del self.cfg["response_headers"]["X-Frame-Options"]
        self.cfg["response_headers"]["Content-Security-Policy"] = "default-src 'none'"
        self.assertIn("WAF-013", self._rule_ids(self.cfg))

    def test_114_waf013_csp_frame_ancestors_without_xfo_passes(self) -> None:
        del self.cfg["response_headers"]["X-Frame-Options"]
        self.assertNotIn("WAF-013", self._rule_ids(self.cfg))

    def test_115_waf014_logging_disabled_triggers(self) -> None:
        self.cfg["waf"]["logging"]["enabled"] = False
        self.assertIn("WAF-014", self._rule_ids(self.cfg))

    def test_116_waf014_missing_cookie_redaction_triggers(self) -> None:
        self.cfg["waf"]["logging"]["redacted_fields"] = ["authorization", "x-api-key"]
        self.assertIn("WAF-014", self._rule_ids(self.cfg))

    def test_117_waf015_trace_method_allowed_triggers(self) -> None:
        self.cfg["waf"]["allowed_http_methods"].append("TRACE")
        self.assertIn("WAF-015", self._rule_ids(self.cfg))

    def test_118_waf015_paranoia_level_zero_triggers(self) -> None:
        self.cfg["waf"]["paranoia_level"] = 0
        self.assertIn("WAF-015", self._rule_ids(self.cfg))

    def test_119_jwt_header_inspector_accepts_valid_es256(self) -> None:
        tok = _make_jwt({"alg": "ES256", "typ": "JWT", "kid": "key-2026-01"})
        res = waf_mod.inspect_jwt_token_header(tok, ["ES256", "RS256"])
        self.assertTrue(res["valid"])

    def test_120_jwt_header_inspector_rejects_alg_none(self) -> None:
        tok = _make_jwt({"alg": "none", "typ": "JWT"})
        res = waf_mod.inspect_jwt_token_header(tok, ["RS256"])
        self.assertFalse(res["valid"])

    def test_121_jwt_header_inspector_rejects_hs256_confusion(self) -> None:
        tok = _make_jwt({"alg": "HS256", "typ": "JWT"})
        res = waf_mod.inspect_jwt_token_header(tok, ["RS256"])
        self.assertFalse(res["valid"])

    def test_122_jwt_header_inspector_rejects_jku_injection(self) -> None:
        tok = _make_jwt({"alg": "RS256", "jku": "https://evil.attacker/jwks.json"})
        res = waf_mod.inspect_jwt_token_header(tok, ["RS256"])
        self.assertFalse(res["valid"])

    def test_123_jwt_header_inspector_rejects_embedded_jwk(self) -> None:
        tok = _make_jwt({"alg": "RS256", "jwk": {"kty": "RSA"}})
        res = waf_mod.inspect_jwt_token_header(tok, ["RS256"])
        self.assertFalse(res["valid"])

    def test_124_jwt_header_inspector_rejects_x5u_injection(self) -> None:
        tok = _make_jwt({"alg": "RS256", "x5u": "https://evil.attacker/cert.pem"})
        res = waf_mod.inspect_jwt_token_header(tok, ["RS256"])
        self.assertFalse(res["valid"])

    def test_125_jwt_header_inspector_rejects_kid_path_traversal(self) -> None:
        tok = _make_jwt({"alg": "RS256", "kid": "../../etc/passwd"})
        res = waf_mod.inspect_jwt_token_header(tok, ["RS256"])
        self.assertFalse(res["valid"])

    def test_126_jwt_header_inspector_rejects_malformed_token(self) -> None:
        res = waf_mod.inspect_jwt_token_header("not.a.valid.jwt.token", ["RS256"])
        self.assertFalse(res["valid"])

    def test_127_jwt_header_inspector_rejects_bad_base64(self) -> None:
        res = waf_mod.inspect_jwt_token_header("!!!.bbb.ccc", ["RS256"])
        self.assertFalse(res["valid"])

    def test_128_waf_should_fail_threshold(self) -> None:
        self.cfg["waf"]["bot_control"]["enabled"] = False
        findings = waf_mod.audit_waf_jwt_policy(self.cfg)
        self.assertFalse(waf_mod.should_fail(findings, "HIGH"))
        self.assertTrue(waf_mod.should_fail(findings, "MEDIUM"))


class TestK8sIngressHpaResilienceAuditor(unittest.TestCase):
    """Pillar III tests: ING-001..ING-015 & HPA Economic-DoS Cost Modeler."""

    def setUp(self) -> None:
        self.cfg = ing_mod.build_hardened_reference_k8s_config()

    def _rule_ids(self, cfg: dict) -> set[str]:
        return {f.rule_id for f in ing_mod.audit_k8s_ingress_hpa(cfg)}

    def test_129_reference_k8s_config_zero_findings(self) -> None:
        self.assertEqual(ing_mod.audit_k8s_ingress_hpa(self.cfg), [])

    def test_130_catalog_has_exactly_15_rules(self) -> None:
        self.assertEqual(len(ing_mod.RULE_CATALOG), 15)

    def test_131_ing001_ingress_missing_tls_triggers(self) -> None:
        self.cfg["ingresses"][0]["tls"] = []
        self.assertIn("ING-001", self._rule_ids(self.cfg))

    def test_132_ing001_gateway_http_without_redirect_triggers(self) -> None:
        self.cfg["gateways"][0]["listeners"][1]["https_redirect"] = False
        self.assertIn("ING-001", self._rule_ids(self.cfg))

    def test_133_ing001_gateway_https_without_cert_ref_triggers(self) -> None:
        self.cfg["gateways"][0]["listeners"][0]["certificate_refs"] = []
        self.assertIn("ING-001", self._rule_ids(self.cfg))

    def test_134_ing002_ssl_redirect_false_triggers(self) -> None:
        self.cfg["ingresses"][0]["annotations"]["nginx.ingress.kubernetes.io/ssl-redirect"] = "false"
        self.assertIn("ING-002", self._rule_ids(self.cfg))

    def test_135_ing002_force_ssl_redirect_false_triggers(self) -> None:
        self.cfg["ingresses"][0]["annotations"]["nginx.ingress.kubernetes.io/force-ssl-redirect"] = "false"
        self.assertIn("ING-002", self._rule_ids(self.cfg))

    def test_136_ing002_hsts_false_triggers(self) -> None:
        self.cfg["ingresses"][0]["annotations"]["nginx.ingress.kubernetes.io/hsts"] = "false"
        self.assertIn("ING-002", self._rule_ids(self.cfg))

    def test_137_ing003_configuration_snippet_triggers(self) -> None:
        self.cfg["ingresses"][0]["annotations"]["nginx.ingress.kubernetes.io/configuration-snippet"] = "more_set_headers X:1;"
        self.assertIn("ING-003", self._rule_ids(self.cfg))

    def test_138_ing003_server_snippet_triggers(self) -> None:
        self.cfg["ingresses"][0]["annotations"]["nginx.ingress.kubernetes.io/server-snippet"] = "return 200;"
        self.assertIn("ING-003", self._rule_ids(self.cfg))

    def test_139_ing003_stream_snippet_triggers(self) -> None:
        self.cfg["ingresses"][0]["annotations"]["nginx.ingress.kubernetes.io/stream-snippet"] = "proxy_pass x;"
        self.assertIn("ING-003", self._rule_ids(self.cfg))

    def test_140_ing004_plaintext_backend_without_strict_mesh_triggers(self) -> None:
        self.cfg["mesh_peer_authentication"] = "PERMISSIVE"
        self.cfg["ingresses"][0]["annotations"]["nginx.ingress.kubernetes.io/backend-protocol"] = "HTTP"
        self.assertIn("ING-004", self._rule_ids(self.cfg))

    def test_141_ing004_plaintext_backend_with_strict_mesh_passes(self) -> None:
        self.cfg["mesh_peer_authentication"] = "STRICT"
        self.cfg["ingresses"][0]["annotations"]["nginx.ingress.kubernetes.io/backend-protocol"] = "HTTP"
        self.assertNotIn("ING-004", self._rule_ids(self.cfg))

    def test_142_ing005_missing_proxy_body_size_triggers(self) -> None:
        del self.cfg["ingresses"][0]["annotations"]["nginx.ingress.kubernetes.io/proxy-body-size"]
        self.assertIn("ING-005", self._rule_ids(self.cfg))

    def test_143_ing005_zero_proxy_body_size_triggers(self) -> None:
        self.cfg["ingresses"][0]["annotations"]["nginx.ingress.kubernetes.io/proxy-body-size"] = "0"
        self.assertIn("ING-005", self._rule_ids(self.cfg))

    def test_144_ing006_missing_default_deny_netpol_triggers(self) -> None:
        self.cfg["network_policies"] = [self.cfg["network_policies"][1]]
        self.assertIn("ING-006", self._rule_ids(self.cfg))

    def test_145_ing006_default_deny_ingress_only_still_triggers(self) -> None:
        self.cfg["network_policies"][0]["policy_types"] = ["Ingress"]
        self.assertIn("ING-006", self._rule_ids(self.cfg))

    def test_146_ing007_empty_namespace_selector_triggers(self) -> None:
        self.cfg["network_policies"][1]["ingress"][0]["from"] = [{"namespace_selector": {}}]
        self.assertIn("ING-007", self._rule_ids(self.cfg))

    def test_147_ing007_empty_pod_selector_without_ns_triggers(self) -> None:
        self.cfg["network_policies"][1]["ingress"][0]["from"] = [{"pod_selector": {}}]
        self.assertIn("ING-007", self._rule_ids(self.cfg))

    def test_148_ing008_wildcard_reference_grant_triggers(self) -> None:
        self.cfg["reference_grants"][0]["from"][0]["namespace"] = "*"
        self.assertIn("ING-008", self._rule_ids(self.cfg))

    def test_149_ing008_secret_reference_grant_triggers(self) -> None:
        self.cfg["reference_grants"][0]["to"][0]["kind"] = "Secret"
        self.assertIn("ING-008", self._rule_ids(self.cfg))

    def test_150_ing009_external_traffic_policy_cluster_triggers(self) -> None:
        self.cfg["gateway_service"]["external_traffic_policy"] = "Cluster"
        self.assertIn("ING-009", self._rule_ids(self.cfg))

    def test_151_ing009_open_loadbalancer_source_ranges_with_waf_triggers(self) -> None:
        self.cfg["gateway_service"]["load_balancer_source_ranges"] = ["0.0.0.0/0"]
        self.assertIn("ING-009", self._rule_ids(self.cfg))

    def test_152_ing009_empty_loadbalancer_source_ranges_with_waf_triggers(self) -> None:
        self.cfg["gateway_service"]["load_balancer_source_ranges"] = []
        self.assertIn("ING-009", self._rule_ids(self.cfg))

    def test_153_ing009_non_waf_fronted_local_policy_passes(self) -> None:
        self.cfg["gateway_service"]["fronted_by_cloud_waf"] = False
        self.cfg["gateway_service"]["load_balancer_source_ranges"] = []
        self.assertNotIn("ING-009", self._rule_ids(self.cfg))

    def test_154_ing010_unbounded_hpa_max_replicas_triggers(self) -> None:
        self.cfg["hpas"][0]["max_replicas"] = 500
        self.assertIn("ING-010", self._rule_ids(self.cfg))

    def test_155_ing010_zero_hpa_max_replicas_triggers(self) -> None:
        self.cfg["hpas"][0]["max_replicas"] = 0
        self.assertIn("ING-010", self._rule_ids(self.cfg))

    def test_156_ing010_boundary_200_max_replicas_passes(self) -> None:
        self.cfg["hpas"][0]["max_replicas"] = 200
        self.assertNotIn("ING-010", self._rule_ids(self.cfg))

    def test_157_ing011_missing_scale_up_policies_triggers(self) -> None:
        self.cfg["hpas"][0]["behavior"]["scale_up"]["policies"] = []
        self.assertIn("ING-011", self._rule_ids(self.cfg))

    def test_158_ing012_short_scale_down_stabilization_triggers(self) -> None:
        self.cfg["hpas"][0]["behavior"]["scale_down"]["stabilization_window_seconds"] = 60
        self.assertIn("ING-012", self._rule_ids(self.cfg))

    def test_159_ing012_boundary_180s_scale_down_passes(self) -> None:
        self.cfg["hpas"][0]["behavior"]["scale_down"]["stabilization_window_seconds"] = 180
        self.assertNotIn("ING-012", self._rule_ids(self.cfg))

    def test_160_ing013_missing_cpu_limit_triggers(self) -> None:
        del self.cfg["deployments"][0]["containers"][0]["resources"]["limits"]["cpu"]
        self.assertIn("ING-013", self._rule_ids(self.cfg))

    def test_161_ing013_missing_memory_request_triggers(self) -> None:
        del self.cfg["deployments"][0]["containers"][0]["resources"]["requests"]["memory"]
        self.assertIn("ING-013", self._rule_ids(self.cfg))

    def test_162_ing014_min_replicas_one_triggers(self) -> None:
        self.cfg["hpas"][0]["min_replicas"] = 1
        self.assertIn("ING-014", self._rule_ids(self.cfg))

    def test_163_ing014_missing_pdb_triggers(self) -> None:
        self.cfg["pdbs"] = []
        self.assertIn("ING-014", self._rule_ids(self.cfg))

    def test_164_ing015_missing_autoscaler_max_nodes_triggers(self) -> None:
        self.cfg["cluster_autoscaler"]["max_nodes"] = 0
        self.assertIn("ING-015", self._rule_ids(self.cfg))

    def test_165_ing015_excessive_autoscaler_max_nodes_triggers(self) -> None:
        self.cfg["cluster_autoscaler"]["max_nodes"] = 1000
        self.assertIn("ING-015", self._rule_ids(self.cfg))

    def test_166_ing015_missing_vcpu_limit_triggers(self) -> None:
        self.cfg["cluster_autoscaler"]["max_vcpu_limit"] = 0
        self.assertIn("ING-015", self._rule_ids(self.cfg))

    def test_167_ing_should_fail_threshold(self) -> None:
        self.cfg["pdbs"] = []
        findings = ing_mod.audit_k8s_ingress_hpa(self.cfg)
        self.assertFalse(ing_mod.should_fail(findings, "HIGH"))
        self.assertTrue(ing_mod.should_fail(findings, "MEDIUM"))


class TestHpaBurstCostModeler(unittest.TestCase):
    """tool_313 parity tests for `model_hpa_burst_cost()`."""

    def test_168_low_risk_bounded_spike(self) -> None:
        r = ing_mod.model_hpa_burst_cost(
            baseline_rps=200, attack_rps=300, pod_capacity_rps=100,
            min_replicas=3, max_replicas=10, pod_cpu_cores=0.5,
            node_allocatable_cpu_cores=8.0, node_hourly_usd=0.40, cluster_max_nodes=10,
        )
        self.assertEqual(r.economic_dos_risk, "LOW")
        self.assertFalse(r.replicas_clamped_by_max)
        self.assertFalse(r.node_cap_hit)

    def test_169_medium_risk_2x_cost_multiplier(self) -> None:
        r = ing_mod.model_hpa_burst_cost(
            baseline_rps=500, attack_rps=2500, pod_capacity_rps=100,
            min_replicas=3, max_replicas=40, pod_cpu_cores=1.0,
            node_allocatable_cpu_cores=8.0, node_hourly_usd=0.40, cluster_max_nodes=10,
        )
        self.assertGreaterEqual(r.monthly_blast_multiplier, 2.0)
        self.assertIn(r.economic_dos_risk, ("MEDIUM", "HIGH"))

    def test_170_high_risk_node_cap_hit_with_unserved_rps(self) -> None:
        r = ing_mod.model_hpa_burst_cost(
            baseline_rps=200, attack_rps=10000, pod_capacity_rps=100,
            min_replicas=3, max_replicas=150, pod_cpu_cores=1.0,
            node_allocatable_cpu_cores=8.0, node_hourly_usd=0.50, cluster_max_nodes=5,
        )
        self.assertTrue(r.node_cap_hit)
        self.assertEqual(r.attack_nodes_effective, 5)
        self.assertGreater(r.unserved_attack_rps, 0.0)
        self.assertEqual(r.economic_dos_risk, "HIGH")

    def test_171_critical_risk_unbounded_denial_of_wallet(self) -> None:
        r = ing_mod.model_hpa_burst_cost(
            baseline_rps=150, attack_rps=15000, pod_capacity_rps=100,
            min_replicas=2, max_replicas=300, pod_cpu_cores=1.0,
            node_allocatable_cpu_cores=8.0, node_hourly_usd=0.45, cluster_max_nodes=100,
        )
        self.assertEqual(r.economic_dos_risk, "CRITICAL")
        self.assertGreaterEqual(r.monthly_blast_multiplier, 10.0)

    def test_172_replicas_clamped_by_max_replicas(self) -> None:
        r = ing_mod.model_hpa_burst_cost(
            baseline_rps=100, attack_rps=8000, pod_capacity_rps=100,
            min_replicas=2, max_replicas=25, pod_cpu_cores=0.5,
            node_allocatable_cpu_cores=8.0, node_hourly_usd=0.40, cluster_max_nodes=20,
        )
        self.assertTrue(r.replicas_clamped_by_max)
        self.assertEqual(r.effective_attack_replicas, 25)

    def test_173_attack_event_usd_scales_with_duration(self) -> None:
        r1 = ing_mod.model_hpa_burst_cost(200, 2000, 100, 2, 40, 1.0, 8.0, 0.5, 20, attack_duration_hours=12.0)
        r2 = ing_mod.model_hpa_burst_cost(200, 2000, 100, 2, 40, 1.0, 8.0, 0.5, 20, attack_duration_hours=24.0)
        self.assertAlmostEqual(r2.attack_event_usd, r1.attack_event_usd * 2.0, places=2)

    def test_174_negative_baseline_rps_raises(self) -> None:
        with self.assertRaises(ValueError):
            ing_mod.model_hpa_burst_cost(-1, 100, 50, 2, 10, 0.5, 8.0, 0.4, 5)

    def test_175_zero_pod_capacity_raises(self) -> None:
        with self.assertRaises(ValueError):
            ing_mod.model_hpa_burst_cost(100, 200, 0, 2, 10, 0.5, 8.0, 0.4, 5)

    def test_176_max_less_than_min_replicas_raises(self) -> None:
        with self.assertRaises(ValueError):
            ing_mod.model_hpa_burst_cost(100, 200, 50, 10, 5, 0.5, 8.0, 0.4, 5)

    def test_177_zero_cpu_raises(self) -> None:
        with self.assertRaises(ValueError):
            ing_mod.model_hpa_burst_cost(100, 200, 50, 2, 10, 0.0, 8.0, 0.4, 5)

    def test_178_zero_node_cost_raises(self) -> None:
        with self.assertRaises(ValueError):
            ing_mod.model_hpa_burst_cost(100, 200, 50, 2, 10, 0.5, 8.0, 0.0, 5)

    def test_179_zero_cluster_max_nodes_raises(self) -> None:
        with self.assertRaises(ValueError):
            ing_mod.model_hpa_burst_cost(100, 200, 50, 2, 10, 0.5, 8.0, 0.4, 0)

    def test_180_invalid_attack_duration_raises(self) -> None:
        with self.assertRaises(ValueError):
            ing_mod.model_hpa_burst_cost(100, 200, 50, 2, 10, 0.5, 8.0, 0.4, 5, attack_duration_hours=0.0)

    def test_181_invalid_target_utilization_raises(self) -> None:
        with self.assertRaises(ValueError):
            ing_mod.model_hpa_burst_cost(100, 200, 50, 2, 10, 0.5, 8.0, 0.4, 5, target_cpu_utilization=1.5)

    def test_182_report_to_dict_serializable(self) -> None:
        r = ing_mod.model_hpa_burst_cost(100, 500, 50, 2, 20, 0.5, 8.0, 0.4, 5)
        self.assertIn("projected_30d_sustained_attack_usd", json.dumps(r.to_dict()))


class TestCrossPlaneKillChainsAndSarifGate(unittest.TestCase):
    """Pillar IV tests: IW-KC01..IW-KC06, 51-rule SARIF 2.1.0 & fail-closed gate."""

    def setUp(self) -> None:
        self.bundle = gate_mod.build_hardened_reference_bundle()

    def test_183_hardened_full_stack_zero_findings(self) -> None:
        ev = gate_mod.evaluate_full_ingress_stack(self.bundle)
        self.assertEqual(ev["summary"]["total_findings"], 0)
        self.assertEqual(ev["summary"]["cross_plane_kill_chains"], 0)
        self.assertFalse(gate_mod.gate_should_fail(ev, "LOW"))

    def test_184_kc01_waf_bypass_to_upstream_mtls_spoof_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"WAF-001", "EKG-003"})}
        self.assertIn("IW-KC01", chains)

    def test_185_kc01_via_ing009_and_ekg004_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"ING-009", "EKG-004"})}
        self.assertIn("IW-KC01", chains)

    def test_186_kc01_left_side_only_does_not_trigger(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"WAF-001", "ING-009"})}
        self.assertNotIn("IW-KC01", chains)

    def test_187_kc02_path_norm_to_admin_takeover_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"EKG-005", "EKG-007"})}
        self.assertIn("IW-KC02", chains)

    def test_188_kc02_xff_spoof_to_ingress_snippet_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"EKG-006", "ING-003"})}
        self.assertIn("IW-KC02", chains)

    def test_189_kc02_right_side_only_does_not_trigger(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"EKG-007", "ING-003"})}
        self.assertNotIn("IW-KC02", chains)

    def test_190_kc03_economic_dos_hpa_exhaustion_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"WAF-005", "ING-010"})}
        self.assertIn("IW-KC03", chains)

    def test_191_kc03_unbounded_burst_and_autoscaler_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"EKG-009", "ING-015"})}
        self.assertIn("IW-KC03", chains)

    def test_192_kc03_single_side_does_not_trigger(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"EKG-008", "WAF-006"})}
        self.assertNotIn("IW-KC03", chains)

    def test_193_kc04_jwt_alg_none_to_lateral_pivot_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"WAF-008", "ING-006"})}
        self.assertIn("IW-KC04", chains)

    def test_194_kc04_jwks_injection_to_admin_api_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"WAF-010", "EKG-007"})}
        self.assertIn("IW-KC04", chains)

    def test_195_kc04_single_side_does_not_trigger(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"WAF-008", "WAF-009"})}
        self.assertNotIn("IW-KC04", chains)

    def test_196_kc05_oversize_payload_to_no_circuit_breaker_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"WAF-003", "EKG-010"})}
        self.assertIn("IW-KC05", chains)

    def test_197_kc05_ingress_body_unlimited_to_no_pod_limits_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"ING-005", "ING-013"})}
        self.assertIn("IW-KC05", chains)

    def test_198_kc05_single_side_does_not_trigger(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"EKG-010", "EKG-011"})}
        self.assertNotIn("IW-KC05", chains)

    def test_199_kc06_blind_edge_cors_and_no_logging_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"EKG-013", "EKG-015"})}
        self.assertIn("IW-KC06", chains)

    def test_200_kc06_weak_hsts_and_unredacted_waf_log_triggers(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"WAF-011", "WAF-014"})}
        self.assertIn("IW-KC06", chains)

    def test_201_kc06_single_side_does_not_trigger(self) -> None:
        chains = {c.rule_id for c in gate_mod.correlate_kill_chains({"WAF-011", "WAF-012"})}
        self.assertNotIn("IW-KC06", chains)

    def test_202_all_six_kill_chains_fire_end_to_end_on_vulnerable_bundle(self) -> None:
        b = copy.deepcopy(self.bundle)
        b["gateway"]["clusters"][0]["mtls"]["enabled"] = False  # EKG-003
        b["gateway"]["http_connection_manager"]["normalize_path"] = False  # EKG-005
        b["gateway"]["admin"]["address"] = "0.0.0.0"  # EKG-007
        b["gateway"]["rate_limit"]["enabled"] = False  # EKG-008
        del b["gateway"]["clusters"][0]["circuit_breakers"]  # EKG-010
        b["gateway"]["cors"] = {"allow_origins": ["*"], "allow_credentials": True}  # EKG-013
        b["gateway"]["access_log"]["enabled"] = False  # EKG-015
        b["waf_policy"]["waf"]["mode"] = "COUNT"  # WAF-001
        b["waf_policy"]["waf"]["oversize_body_handling"] = "CONTINUE"  # WAF-003
        b["waf_policy"]["jwt"]["allowed_algorithms"] = ["none"]  # WAF-008
        b["kubernetes"]["network_policies"] = []  # ING-006
        b["kubernetes"]["hpas"][0]["max_replicas"] = 500  # ING-010
        ev = gate_mod.evaluate_full_ingress_stack(b)
        fired_kcs = {kc["rule_id"] for kc in ev["kill_chains"]}
        self.assertEqual(fired_kcs, {"IW-KC01", "IW-KC02", "IW-KC03", "IW-KC04", "IW-KC05", "IW-KC06"})

    def test_203_sarif_schema_version_and_uri(self) -> None:
        ev = gate_mod.evaluate_full_ingress_stack(self.bundle)
        sarif = gate_mod.build_sarif_report(ev)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])

    def test_204_sarif_contains_exactly_51_unique_rules(self) -> None:
        rules = gate_mod.get_all_51_rule_descriptors()
        self.assertEqual(len(rules), 51)
        ids = [r["id"] for r in rules]
        self.assertEqual(len(set(ids)), 51)

    def test_205_sarif_rule_prefixes_distribution(self) -> None:
        ids = [r["id"] for r in gate_mod.get_all_51_rule_descriptors()]
        self.assertEqual(sum(1 for i in ids if i.startswith("EKG-")), 15)
        self.assertEqual(sum(1 for i in ids if i.startswith("WAF-")), 15)
        self.assertEqual(sum(1 for i in ids if i.startswith("ING-")), 15)
        self.assertEqual(sum(1 for i in ids if i.startswith("IW-KC")), 6)

    def test_206_sarif_results_match_findings_count(self) -> None:
        self.bundle["gateway"]["admin"]["address"] = "0.0.0.0"
        self.bundle["waf_policy"]["jwt"]["allowed_algorithms"] = ["none"]
        ev = gate_mod.evaluate_full_ingress_stack(self.bundle)
        sarif = gate_mod.build_sarif_report(ev, artifact_uri="prod.json")
        self.assertEqual(len(sarif["runs"][0]["results"]), ev["summary"]["total_findings"])
        self.assertEqual(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "prod.json",
        )

    def test_207_sarif_ecosystem_alignment_metadata(self) -> None:
        ev = gate_mod.evaluate_full_ingress_stack(self.bundle)
        sarif = gate_mod.build_sarif_report(ev)
        eco = sarif["runs"][0]["properties"]["ecosystem_alignment"]
        self.assertIn("LS-141 ($89)", eco)
        self.assertIn("tool_311", eco)
        self.assertIn("tool_313", eco)
        self.assertIn("LS-130 ($999)", eco)

    def test_208_sarif_kill_chain_properties_include_contributing_rules(self) -> None:
        self.bundle["waf_policy"]["waf"]["mode"] = "COUNT"
        self.bundle["gateway"]["clusters"][0]["mtls"]["enabled"] = False
        ev = gate_mod.evaluate_full_ingress_stack(self.bundle)
        sarif = gate_mod.build_sarif_report(ev)
        kc_res = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "IW-KC01"]
        self.assertEqual(len(kc_res), 1)
        self.assertIn("WAF-001", kc_res[0]["properties"]["contributing_rules"])
        self.assertIn("EKG-003", kc_res[0]["properties"]["contributing_rules"])

    def test_209_sarif_compliance_tags_present_on_kill_chain_descriptors(self) -> None:
        rules = {r["id"]: r for r in gate_mod.get_all_51_rule_descriptors()}
        for kc_id in ("IW-KC01", "IW-KC02", "IW-KC03", "IW-KC04", "IW-KC05", "IW-KC06"):
            props = rules[kc_id]["properties"]
            self.assertTrue(props["pci_dss"].startswith("PCI-DSS 4.0"))
            self.assertTrue(props["nist_zt"].startswith("NIST SP 800-207"))
            self.assertTrue(props["dora_ref"].startswith("EU DORA"))

    def test_210_sarif_is_valid_json_roundtrip(self) -> None:
        self.bundle["kubernetes"]["hpas"][0]["max_replicas"] = 999
        ev = gate_mod.evaluate_full_ingress_stack(self.bundle)
        raw = json.dumps(gate_mod.build_sarif_report(ev))
        parsed = json.loads(raw)
        self.assertEqual(parsed["version"], "2.1.0")


class TestCliExitCodesAndOutputs(unittest.TestCase):
    """CLI end-to-end tests across all 4 executables (exit 0 vs fail-closed exit 2)."""

    def test_211_ekg_cli_clean_exits_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "gw.json"
            p.write_text(json.dumps(ekg_mod.build_hardened_reference_config()), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ekg_mod.main(["--config", str(p), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["finding_count"], 0)

    def test_212_ekg_cli_vulnerable_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = ekg_mod.build_hardened_reference_config()
            cfg["admin"]["address"] = "0.0.0.0"
            p = Path(tmp) / "gw.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ekg_mod.main(["--config", str(p), "--fail-on", "HIGH"])
            self.assertEqual(rc, 2)
            self.assertIn("EKG-007", buf.getvalue())

    def test_213_ekg_cli_burst_calc_ok_exits_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ekg_mod.main(
                ["--burst-calc", "--tokens-per-fill", "200", "--max-tokens", "400",
                 "--spike-rps", "300", "--downstream-max-rps", "1000"]
            )
        self.assertEqual(rc, 0)
        self.assertFalse(json.loads(buf.getvalue())["downstream_overload"])

    def test_214_ekg_cli_burst_calc_overload_exits_2(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ekg_mod.main(
                ["--burst-calc", "--tokens-per-fill", "200", "--max-tokens", "800",
                 "--spike-rps", "1500", "--downstream-max-rps", "500"]
            )
        self.assertEqual(rc, 2)
        self.assertTrue(json.loads(buf.getvalue())["downstream_overload"])

    def test_215_waf_cli_clean_exits_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "waf.json"
            p.write_text(json.dumps(waf_mod.build_hardened_reference_waf_config()), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = waf_mod.main(["--config", str(p), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["finding_count"], 0)

    def test_216_waf_cli_vulnerable_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = waf_mod.build_hardened_reference_waf_config()
            cfg["waf"]["mode"] = "COUNT"
            p = Path(tmp) / "waf.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = waf_mod.main(["--config", str(p), "--fail-on", "CRITICAL"])
            self.assertEqual(rc, 2)
            self.assertIn("WAF-001", buf.getvalue())

    def test_217_ing_cli_clean_exits_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "k8s.json"
            p.write_text(json.dumps(ing_mod.build_hardened_reference_k8s_config()), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ing_mod.main(["--config", str(p), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["finding_count"], 0)

    def test_218_ing_cli_vulnerable_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = ing_mod.build_hardened_reference_k8s_config()
            cfg["network_policies"] = []
            p = Path(tmp) / "k8s.json"
            p.write_text(json.dumps(cfg), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ing_mod.main(["--config", str(p), "--fail-on", "HIGH"])
            self.assertEqual(rc, 2)
            self.assertIn("ING-006", buf.getvalue())

    def test_219_ing_cli_cost_model_low_exits_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ing_mod.main(
                ["--cost-model", "--baseline-rps", "200", "--attack-rps", "300",
                 "--max-replicas", "15", "--cluster-max-nodes", "10"]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["economic_dos_risk"], "LOW")

    def test_220_ing_cli_cost_model_critical_exits_2(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ing_mod.main(
                ["--cost-model", "--baseline-rps", "100", "--attack-rps", "12000",
                 "--max-replicas", "250", "--cluster-max-nodes", "100"]
            )
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(buf.getvalue())["economic_dos_risk"], "CRITICAL")

    def test_221_unified_gate_cli_clean_writes_sarif_and_exits_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bpath = Path(tmp) / "bundle.json"
            spath = Path(tmp) / "out.sarif"
            bpath.write_text(json.dumps(gate_mod.build_hardened_reference_bundle()), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate_mod.main(["--bundle", str(bpath), "--sarif-out", str(spath), "--fail-on", "LOW"])
            self.assertEqual(rc, 0)
            self.assertTrue(spath.exists())
            sarif = json.loads(spath.read_text(encoding="utf-8"))
            self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 51)
            self.assertEqual(len(sarif["runs"][0]["results"]), 0)

    def test_222_unified_gate_cli_kill_chain_exits_2_and_writes_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = gate_mod.build_hardened_reference_bundle()
            bundle["waf_policy"]["waf"]["rate_based_rule"]["enabled"] = False
            bundle["kubernetes"]["hpas"][0]["max_replicas"] = 400
            bpath = Path(tmp) / "bundle.json"
            spath = Path(tmp) / "out.sarif"
            bpath.write_text(json.dumps(bundle), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate_mod.main(["--bundle", str(bpath), "--sarif-out", str(spath), "--json"])
            self.assertEqual(rc, 2)
            out = json.loads(buf.getvalue())
            self.assertGreaterEqual(out["summary"]["cross_plane_kill_chains"], 1)
            sarif = json.loads(spath.read_text(encoding="utf-8"))
            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("IW-KC03", rule_ids)

    def test_223_unified_gate_cli_text_mode_prints_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bpath = Path(tmp) / "bundle.json"
            bpath.write_text(json.dumps(gate_mod.build_hardened_reference_bundle()), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate_mod.main(["--bundle", str(bpath)])
            self.assertEqual(rc, 0)
            self.assertIn("51 rules evaluated", buf.getvalue())


class TestSovereignStdlibAndZeroPycHygiene(unittest.TestCase):
    """AST pure Python standard-library verification, rule integrity, and zero .pyc checks."""

    LOCAL_MODULES = {
        "envoy_kong_gateway_auditor",
        "cloud_waf_jwt_policy_auditor",
        "k8s_ingress_hpa_resilience_auditor",
        "unified_ingress_waf_sarif_gate",
    }

    def _check_file_stdlib_only(self, filename: str) -> None:
        path = SUITE_DIR / filename
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=filename)
        stdlib = sys.stdlib_module_names
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertTrue(
                        top in stdlib or top in self.LOCAL_MODULES,
                        f"Non-stdlib import '{top}' in {filename}",
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertTrue(
                    top in stdlib or top in self.LOCAL_MODULES,
                    f"Non-stdlib from-import '{top}' in {filename}",
                )

    def test_224_ast_stdlib_only_envoy_kong_auditor(self) -> None:
        self._check_file_stdlib_only("envoy_kong_gateway_auditor.py")

    def test_225_ast_stdlib_only_cloud_waf_auditor(self) -> None:
        self._check_file_stdlib_only("cloud_waf_jwt_policy_auditor.py")

    def test_226_ast_stdlib_only_k8s_ingress_auditor(self) -> None:
        self._check_file_stdlib_only("k8s_ingress_hpa_resilience_auditor.py")

    def test_227_ast_stdlib_only_unified_sarif_gate(self) -> None:
        self._check_file_stdlib_only("unified_ingress_waf_sarif_gate.py")

    def test_228_ast_stdlib_only_test_suite(self) -> None:
        self._check_file_stdlib_only("test_ingress_waf_security_suite.py")

    def test_229_zero_pyc_files_in_code_samples(self) -> None:
        pyc_files = list(SUITE_DIR.rglob("*.pyc"))
        self.assertEqual(pyc_files, [], f"Found forbidden .pyc files: {pyc_files}")

    def test_230_zero_pycache_dirs_in_code_samples(self) -> None:
        pycache_dirs = [p for p in SUITE_DIR.rglob("__pycache__") if p.is_dir()]
        self.assertEqual(pycache_dirs, [], f"Found forbidden __pycache__ dirs: {pycache_dirs}")

    def test_231_all_ekg_rules_have_valid_cwe_and_owasp(self) -> None:
        for rid, meta in ekg_mod.RULE_CATALOG.items():
            self.assertTrue(meta["cwe"].startswith("CWE-"), rid)
            self.assertTrue(meta["owasp_api"].startswith("API"), rid)

    def test_232_all_waf_rules_have_valid_cwe_and_owasp(self) -> None:
        for rid, meta in waf_mod.RULE_CATALOG.items():
            self.assertTrue(meta["cwe"].startswith("CWE-"), rid)
            self.assertTrue(meta["owasp_api"].startswith("API"), rid)

    def test_233_all_ing_rules_have_valid_cwe_and_owasp(self) -> None:
        for rid, meta in ing_mod.RULE_CATALOG.items():
            self.assertTrue(meta["cwe"].startswith("CWE-"), rid)
            self.assertTrue(meta["owasp_api"].startswith("API"), rid)

    def test_234_all_kill_chains_reference_valid_single_plane_rules(self) -> None:
        valid_ids = (
            set(ekg_mod.RULE_CATALOG.keys())
            | set(waf_mod.RULE_CATALOG.keys())
            | set(ing_mod.RULE_CATALOG.keys())
        )
        for kc_id, meta in gate_mod.KILL_CHAIN_CATALOG.items():
            self.assertTrue(meta["left_triggers"].issubset(valid_ids), kc_id)
            self.assertTrue(meta["right_triggers"].issubset(valid_ids), kc_id)

    def test_235_ls141_gw_rules_coverage_spans_gw001_to_gw028(self) -> None:
        refs = {m["ls141_ref"] for m in ekg_mod.RULE_CATALOG.values()} | {
            m["ls141_ref"] for m in waf_mod.RULE_CATALOG.values()
        }
        expected = {f"GW{i:03d}" for i in range(1, 29)}
        self.assertEqual(refs, expected)

    def test_236_all_51_rules_have_nonempty_remediation(self) -> None:
        for desc in gate_mod.get_all_51_rule_descriptors():
            self.assertGreater(len(desc["help"]["text"].strip()), 20, desc["id"])

    def test_237_severity_ordering_monotonicity(self) -> None:
        self.assertLess(ekg_mod.SEVERITY_ORDER["LOW"], ekg_mod.SEVERITY_ORDER["MEDIUM"])
        self.assertLess(ekg_mod.SEVERITY_ORDER["MEDIUM"], ekg_mod.SEVERITY_ORDER["HIGH"])
        self.assertLess(ekg_mod.SEVERITY_ORDER["HIGH"], ekg_mod.SEVERITY_ORDER["CRITICAL"])

    def test_238_readme_exists_and_references_ecosystem(self) -> None:
        readme = (SUITE_DIR / "README.md").read_text(encoding="utf-8")
        for token in ("LS-141", "tool_311", "tool_313", "LS-130", "SARIF 2.1.0"):
            self.assertIn(token, readme)


if __name__ == "__main__":
    unittest.main()
