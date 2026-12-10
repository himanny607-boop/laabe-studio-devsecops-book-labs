#!/usr/bin/env python3
"""
test_zero_dep_config_observability.py — Comprehensive 44-test unittest suite
for Book70: Zero-Dependency Config & Observability Engineering (Laabe Studio).

Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_zero_dep_config_observability.py
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import TestCase

import envguard_contract_engine as eg
import loglens_observability_engine as ll


SAMPLE_SCHEMA_DICT = {
    "version": "2.1",
    "allow_unknown": False,
    "fields": {
        "APP_ENV": {"type": "enum", "required": True, "allowed_values": ["dev", "staging", "production"]},
        "PORT": {"type": "port", "required": True, "default": "8080", "min_value": 1024, "max_value": 65535},
        "WORKERS": {"type": "int", "required": True, "min_value": 1, "max_value": 64},
        "SAMPLE_RATE": {"type": "float", "required": False, "default": "0.25", "min_value": 0.0, "max_value": 1.0},
        "DEBUG": {"type": "bool", "required": True},
        "PUBLIC_URL": {"type": "url", "required": True, "require_https": True},
        "ALERT_EMAIL": {"type": "email", "required": True},
        "API_SIGNING_SECRET": {"type": "str", "required": True, "secret": True, "min_length": 16},
        "TENANT_PREFIX": {"type": "str", "required": False, "regex": r"^[a-z]{2,8}_[0-9]{2}$"},
    },
}


class TestEnvGuardLexerAndParser(TestCase):
    def test_01_basic_key_value_parsing(self) -> None:
        res = eg.parse_dotenv("APP_ENV=production\nPORT=8443\n")
        self.assertEqual(res.values, {"APP_ENV": "production", "PORT": "8443"})
        self.assertEqual(res.diagnostics, [])

    def test_02_utf8_bom_and_comments_ignored(self) -> None:
        raw = "\ufeff# Header comment\n\n  # Indented comment\nAPP_ENV=staging # inline note\n"
        res = eg.parse_dotenv(raw)
        self.assertEqual(res.values["APP_ENV"], "staging")
        self.assertEqual(res.diagnostics, [])

    def test_03_export_prefix_supported(self) -> None:
        res = eg.parse_dotenv("export APP_ENV=production\nexport\tPORT=9000\n")
        self.assertEqual(res.values["APP_ENV"], "production")
        self.assertEqual(res.values["PORT"], "9000")

    def test_04_double_quoted_escapes_and_hash_preserved(self) -> None:
        raw = 'MSG="line1\\nline2\\t#not-comment\\"end\\""\n'
        res = eg.parse_dotenv(raw)
        self.assertEqual(res.values["MSG"], 'line1\nline2\t#not-comment"end"')
        self.assertEqual(res.diagnostics, [])

    def test_05_single_quoted_literal_backslash(self) -> None:
        raw = r"PATTERN='^\d+\nliteral#hash'" + "\n"
        res = eg.parse_dotenv(raw)
        self.assertEqual(res.values["PATTERN"], r"^\d+\nliteral#hash")

    def test_06_hash_without_leading_space_stays_in_unquoted_value(self) -> None:
        res = eg.parse_dotenv("COLOR=#1a2b3c\nURL=https://example.com/path#frag\n")
        self.assertEqual(res.values["COLOR"], "#1a2b3c")
        self.assertEqual(res.values["URL"], "https://example.com/path#frag")

    def test_07_malformed_line_missing_equals(self) -> None:
        res = eg.parse_dotenv("BROKEN_LINE_NO_EQUALS\nPORT=8080\n")
        self.assertEqual(len(res.diagnostics), 1)
        self.assertEqual(res.diagnostics[0].code, "EG-001")
        self.assertEqual(res.diagnostics[0].line, 1)

    def test_08_invalid_identifier_rejected(self) -> None:
        res = eg.parse_dotenv("9BAD_KEY=hello\nBAD-DASH=1\n")
        codes = [d.code for d in res.diagnostics]
        self.assertEqual(codes, ["EG-002", "EG-002"])

    def test_09_unterminated_quote_emits_eg003(self) -> None:
        res = eg.parse_dotenv('SECRET="unterminated_value\n')
        self.assertEqual(res.diagnostics[0].code, "EG-003")

    def test_10_trailing_garbage_after_quote_emits_eg004(self) -> None:
        res = eg.parse_dotenv('KEY="ok" unexpected_tail\n')
        self.assertEqual(res.diagnostics[0].code, "EG-004")

    def test_11_duplicate_key_strict_emits_eg005(self) -> None:
        res = eg.parse_dotenv("PORT=8080\nPORT=9090\n", strict_duplicates=True)
        self.assertEqual(res.duplicate_keys, ["PORT"])
        self.assertEqual(res.diagnostics[0].code, "EG-005")
        self.assertEqual(res.values["PORT"], "9090")

    def test_12_duplicate_key_non_strict_allows_override(self) -> None:
        res = eg.parse_dotenv("PORT=8080\nPORT=9090\n", strict_duplicates=False)
        self.assertEqual(res.duplicate_keys, ["PORT"])
        self.assertEqual(res.diagnostics, [])


class TestEnvGuardSchemaAndDrift(TestCase):
    def setUp(self) -> None:
        self.schema = eg.ConfigSchema.from_dict(SAMPLE_SCHEMA_DICT)
        self.valid_env = "\n".join(
            [
                "APP_ENV=production",
                "PORT=8443",
                "WORKERS=8",
                "SAMPLE_RATE=0.5",
                "DEBUG=false",
                "PUBLIC_URL=https://api.example.com",
                "ALERT_EMAIL=ops@example.com",
                "API_SIGNING_SECRET=K9mP4xQ8vR2nL7wZ3jB6tY1cF5hD0sA9",
                "TENANT_PREFIX=prod_01",
            ]
        )

    def test_13_valid_production_contract_passes(self) -> None:
        report = eg.validate_config(eg.parse_dotenv(self.valid_env), self.schema, environment="production")
        self.assertTrue(report.passed)
        self.assertEqual(report.error_count, 0)
        self.assertEqual(report.coerced["PORT"], 8443)
        self.assertEqual(report.coerced["WORKERS"], 8)
        self.assertFalse(report.coerced["DEBUG"])
        self.assertEqual(len(report.contract_fingerprint), 64)

    def test_14_default_values_applied_when_omitted(self) -> None:
        lines = [l for l in self.valid_env.splitlines() if not l.startswith(("PORT=", "SAMPLE_RATE="))]
        report = eg.validate_config(eg.parse_dotenv("\n".join(lines)), self.schema, environment="production")
        self.assertTrue(report.passed)
        self.assertEqual(report.coerced["PORT"], 8080)
        self.assertAlmostEqual(report.coerced["SAMPLE_RATE"], 0.25)

    def test_15_missing_required_key_blocks_release(self) -> None:
        lines = [l for l in self.valid_env.splitlines() if not l.startswith("WORKERS=")]
        report = eg.validate_config(eg.parse_dotenv("\n".join(lines)), self.schema, environment="production")
        self.assertFalse(report.passed)
        self.assertIn("EG-010", [f.code for f in report.findings])

    def test_16_undeclared_unknown_key_rejected_when_strict(self) -> None:
        raw = self.valid_env + "\nROGUE_FLAG=true\n"
        report = eg.validate_config(eg.parse_dotenv(raw), self.schema, environment="production")
        self.assertFalse(report.passed)
        self.assertIn("EG-009", [f.code for f in report.findings])

    def test_17_type_coercion_failures_detected(self) -> None:
        bad = self.valid_env.replace("WORKERS=8", "WORKERS=eight").replace("DEBUG=false", "DEBUG=maybe")
        report = eg.validate_config(eg.parse_dotenv(bad), self.schema, environment="production")
        codes = {f.code for f in report.findings}
        self.assertIn("EG-011", codes)
        self.assertIn("EG-013", codes)

    def test_18_port_and_https_url_constraints(self) -> None:
        bad = self.valid_env.replace("PORT=8443", "PORT=70000").replace(
            "PUBLIC_URL=https://api.example.com", "PUBLIC_URL=http://api.example.com"
        )
        report = eg.validate_config(eg.parse_dotenv(bad), self.schema, environment="production")
        codes = {f.code for f in report.findings}
        self.assertIn("EG-014", codes)
        self.assertIn("EG-016", codes)

    def test_19_enum_and_regex_validation(self) -> None:
        bad = self.valid_env.replace("APP_ENV=production", "APP_ENV=qa").replace("TENANT_PREFIX=prod_01", "TENANT_PREFIX=INVALID")
        report = eg.validate_config(eg.parse_dotenv(bad), self.schema, environment="production")
        codes = {f.code for f in report.findings}
        self.assertIn("EG-018", codes)
        self.assertIn("EG-022", codes)

    def test_20_placeholder_and_weak_production_secret_blocked(self) -> None:
        bad1 = self.valid_env.replace("K9mP4xQ8vR2nL7wZ3jB6tY1cF5hD0sA9", "changeme")
        rep1 = eg.validate_config(eg.parse_dotenv(bad1), self.schema, environment="production")
        self.assertIn("EG-023", {f.code for f in rep1.findings})

        bad2 = self.valid_env.replace("K9mP4xQ8vR2nL7wZ3jB6tY1cF5hD0sA9", "aaaaaaaaaaaaaaaaaaaa")
        rep2 = eg.validate_config(eg.parse_dotenv(bad2), self.schema, environment="production")
        self.assertIn("EG-024", {f.code for f in rep2.findings})

    def test_21_shannon_entropy_and_secret_pattern_detection(self) -> None:
        self.assertEqual(eg.shannon_entropy(""), 0.0)
        self.assertLess(eg.shannon_entropy("aaaaaaaa"), 0.01)
        self.assertGreater(eg.shannon_entropy("A1b2C3d4E5f6G7h8"), 3.8)
        flagged, reason = eg.looks_like_secret("RAW_KEY", "AKIA" + "IOSFODNN7EXAMPLE")
        self.assertTrue(flagged)
        self.assertIn("aws_access_key", reason)

    def test_22_contract_fingerprint_deterministic_and_secret_masked(self) -> None:
        parsed = eg.parse_dotenv(self.valid_env)
        fp1 = eg.fingerprint_contract(self.schema, parsed.values)
        fp2 = eg.fingerprint_contract(self.schema, dict(reversed(list(parsed.values.items()))))
        self.assertEqual(fp1, fp2)
        redacted = eg.redact_config(self.schema, parsed.values)
        self.assertNotIn("K9mP4xQ8vR2nL7wZ3jB6tY1cF5hD0sA9", redacted["API_SIGNING_SECRET"])
        self.assertEqual(redacted["APP_ENV"], "production")

    def test_23_matrix_drift_missing_extra_and_secret_reuse(self) -> None:
        matrix = {
            "production": {"APP_ENV": "production", "PORT": "8443", "API_SIGNING_SECRET": "SharedProdSecretValue123456!"},
            "staging": {"APP_ENV": "staging", "API_SIGNING_SECRET": "SharedProdSecretValue123456!", "STAGING_ONLY": "1"},
        }
        drift = eg.diff_environment_matrix(matrix, self.schema, baseline_env="production")
        self.assertTrue(drift.has_blocking_drift)
        kinds = {i.kind for i in drift.items}
        self.assertEqual(kinds, {"MISSING_IN_TARGET", "EXTRA_IN_TARGET", "SECRET_REUSE"})

    def test_24_envguard_cli_pass_and_fail_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_schema = Path(td) / "schema.json"
            p_ok = Path(td) / ".env.ok"
            p_bad = Path(td) / ".env.bad"
            p_schema.write_text(json.dumps(SAMPLE_SCHEMA_DICT), encoding="utf-8")
            p_ok.write_text(self.valid_env, encoding="utf-8")
            p_bad.write_text("APP_ENV=invalid\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_ok = eg.main(["--env-file", str(p_ok), "--schema", str(p_schema), "--json"])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(buf.getvalue())["passed"])

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_bad = eg.main(["--env-file", str(p_bad), "--schema", str(p_schema)])
            self.assertEqual(rc_bad, 1)
            self.assertIn("ENVGUARD FAIL", buf2.getvalue())


class TestLogLensObservabilityEngine(TestCase):
    def _make_line(
        self,
        ts: str = "2026-12-09T01:00:00Z",
        level: str = "INFO",
        service: str = "gateway",
        route: str = "/api/v1/orders",
        status: int = 200,
        latency_ms: float = 25.0,
        trace_id: str = "tr-001",
        msg: str = "ok",
        **extra,
    ) -> str:
        rec = {
            "ts": ts,
            "level": level,
            "service": service,
            "route": route,
            "status": status,
            "latency_ms": latency_ms,
            "trace_id": trace_id,
            "msg": msg,
            **extra,
        }
        return json.dumps(rec)

    def test_25_parse_iso_timestamps_utc_z_offset_and_epoch(self) -> None:
        dt_z = ll.parse_iso_timestamp("2026-12-09T01:02:03Z")
        dt_off = ll.parse_iso_timestamp("2026-12-09T03:02:03+02:00")
        dt_ep = ll.parse_iso_timestamp(dt_z.timestamp())
        self.assertEqual(dt_z, dt_off)
        self.assertEqual(int(dt_z.timestamp()), int(dt_ep.timestamp()))

    def test_26_pii_text_redaction_emails_jwt_bearer_ip(self) -> None:
        raw = "user alice@example.org ip 192.168.42.99 auth Bearer tok_1234567890 jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig1234567890"
        cleaned, hits = ll.redact_pii_text(raw)
        self.assertGreaterEqual(hits, 4)
        self.assertNotIn("alice@example.org", cleaned)
        self.assertNotIn("192.168.42.99", cleaned)
        self.assertIn("192.168.x.x", cleaned)
        self.assertIn("[REDACTED_JWT]", cleaned)
        self.assertIn("[REDACTED_EMAIL]", cleaned)

    def test_27_nested_sensitive_json_keys_redacted(self) -> None:
        payload = {"headers": {"Authorization": "Bearer secret999", "X-Req": "ok"}, "nested": [{"api_key": "k_12345"}]}
        cleaned, hits = ll.redact_record_payload(payload)
        self.assertEqual(cleaned["headers"]["Authorization"], "[REDACTED_SECRET]")
        self.assertEqual(cleaned["nested"][0]["api_key"], "[REDACTED_SECRET]")
        self.assertEqual(cleaned["headers"]["X-Req"], "ok")
        self.assertGreaterEqual(hits, 2)

    def test_28_stream_jsonl_tolerates_corrupt_and_blank_lines(self) -> None:
        lines = [
            "",
            "{bad json",
            "[]",
            json.dumps({"ts": "2026-12-09T01:00:00Z", "latency_ms": -5}),
            self._make_line(latency_ms=42.5, msg="contact bob@test.io"),
        ]
        stats = ll.IngestStats()
        recs = list(ll.stream_jsonl(lines, stats=stats, redact_pii=True))
        self.assertEqual(len(recs), 1)
        self.assertEqual(stats.total_lines, 5)
        self.assertEqual(stats.skipped_blank_lines, 1)
        self.assertEqual(stats.malformed_lines, 3)
        self.assertEqual(stats.parsed_records, 1)
        self.assertNotIn("bob@test.io", recs[0].message)

    def test_29_exact_percentile_nist_type7_interpolation(self) -> None:
        vals = [10.0, 20.0, 30.0, 40.0, 50.0]
        self.assertAlmostEqual(ll.exact_percentile(vals, 0.0), 10.0)
        self.assertAlmostEqual(ll.exact_percentile(vals, 50.0), 30.0)
        self.assertAlmostEqual(ll.exact_percentile(vals, 25.0), 20.0)
        self.assertAlmostEqual(ll.exact_percentile(vals, 75.0), 40.0)
        self.assertAlmostEqual(ll.exact_percentile(vals, 100.0), 50.0)
        self.assertAlmostEqual(ll.exact_percentile([7.5], 99.0), 7.5)
        self.assertEqual(ll.exact_percentile([], 50.0), 0.0)

    def test_30_summarize_latencies_monotonic_percentiles(self) -> None:
        data = [float(i) for i in range(1, 1001)]
        s = ll.summarize_latencies(data)
        self.assertEqual(s.count, 1000)
        self.assertAlmostEqual(s.p50_ms, 500.5)
        self.assertLessEqual(s.min_ms, s.p50_ms)
        self.assertLessEqual(s.p50_ms, s.p90_ms)
        self.assertLessEqual(s.p90_ms, s.p95_ms)
        self.assertLessEqual(s.p95_ms, s.p99_ms)
        self.assertLessEqual(s.p99_ms, s.p999_ms)
        self.assertLessEqual(s.p999_ms, s.max_ms)

    def test_31_hdr_bucket_histogram_streaming_accuracy(self) -> None:
        hist = ll.HDRBucketHistogram()
        for v in [12.0] * 50 + [45.0] * 40 + [180.0] * 9 + [450.0]:
            hist.observe(v)
        self.assertEqual(hist.total, 100)
        self.assertGreaterEqual(hist.quantile(0.50), 10.0)
        self.assertLessEqual(hist.quantile(0.50), 20.0)
        self.assertGreaterEqual(hist.quantile(0.99), 150.0)

    def test_32_hdr_bucket_histogram_empty_returns_zero(self) -> None:
        hist = ll.HDRBucketHistogram()
        self.assertEqual(hist.quantile(0.95), 0.0)

    def test_33_slo_passes_within_availability_and_latency_budget(self) -> None:
        lines = [self._make_line(latency_ms=20.0 + (i % 15), status=200) for i in range(200)]
        snap = ll.analyze_jsonl_stream(lines, availability_target=0.99, latency_p99_budget_ms=100.0)
        self.assertTrue(snap.slo.passed)
        self.assertEqual(snap.slo.error_requests, 0)
        self.assertAlmostEqual(snap.slo.observed_availability, 1.0)
        self.assertAlmostEqual(snap.slo.burn_rate, 0.0)

    def test_34_slo_breaches_on_5xx_error_budget_burn(self) -> None:
        lines = [self._make_line(status=200, latency_ms=20.0) for _ in range(95)] + [
            self._make_line(status=503, level="ERROR", latency_ms=30.0) for _ in range(5)
        ]
        snap = ll.analyze_jsonl_stream(lines, availability_target=0.99, latency_p99_budget_ms=200.0)
        self.assertFalse(snap.slo.passed)
        self.assertEqual(snap.slo.error_requests, 5)
        self.assertAlmostEqual(snap.slo.observed_availability, 0.95)
        self.assertAlmostEqual(snap.slo.burn_rate, 5.0, places=2)

    def test_35_slo_breaches_on_p99_latency_budget_exceeded(self) -> None:
        lines = [self._make_line(latency_ms=15.0) for _ in range(95)] + [
            self._make_line(latency_ms=600.0) for _ in range(5)
        ]
        snap = ll.analyze_jsonl_stream(lines, availability_target=0.99, latency_p99_budget_ms=250.0)
        self.assertFalse(snap.slo.passed)
        self.assertGreater(snap.slo.observed_p99_ms, 250.0)

    def test_36_mad_anomaly_detector_catches_tail_spikes(self) -> None:
        lines = [self._make_line(latency_ms=20.0 + (i % 4), trace_id=f"tr-{i}") for i in range(30)]
        lines.append(self._make_line(latency_ms=420.0, trace_id="tr-spike-1"))
        lines.append(self._make_line(latency_ms=980.0, trace_id="tr-spike-2"))
        snap = ll.analyze_jsonl_stream(lines)
        spike_ids = [a.trace_id for a in snap.anomalies]
        self.assertEqual(spike_ids[0], "tr-spike-2")
        self.assertIn("tr-spike-1", spike_ids)

    def test_37_mad_anomaly_detector_handles_zero_mad_flat_baseline(self) -> None:
        lines = [self._make_line(latency_ms=10.0, trace_id=f"flat-{i}") for i in range(15)]
        lines.append(self._make_line(latency_ms=180.0, trace_id="flat-spike"))
        snap = ll.analyze_jsonl_stream(lines)
        self.assertEqual([a.trace_id for a in snap.anomalies], ["flat-spike"])

    def test_38_route_and_status_class_breakdown(self) -> None:
        lines = [
            self._make_line(route="/health", status=200, latency_ms=2.0),
            self._make_line(route="/api/pay", status=201, latency_ms=80.0),
            self._make_line(route="/api/pay", status=400, level="WARN", latency_ms=40.0),
            self._make_line(route="/api/pay", status=502, level="ERROR", latency_ms=300.0),
        ]
        snap = ll.analyze_jsonl_stream(lines)
        self.assertEqual(snap.status_classes, {"2xx": 2, "4xx": 1, "5xx": 1})
        self.assertEqual(snap.level_counts, {"ERROR": 1, "INFO": 2, "WARN": 1})
        self.assertEqual(snap.by_route["/health"].count, 1)
        self.assertEqual(snap.by_route["/api/pay"].count, 3)

    def test_39_trace_correlation_chronological_order(self) -> None:
        lines = [
            self._make_line(ts="2026-12-09T01:00:02Z", service="db", trace_id="tx-99", latency_ms=12.0),
            self._make_line(ts="2026-12-09T01:00:00Z", service="edge", trace_id="tx-99", latency_ms=3.0),
            self._make_line(ts="2026-12-09T01:00:01Z", service="api", trace_id="tx-99", latency_ms=8.0),
            self._make_line(ts="2026-12-09T01:00:01Z", service="other", trace_id="tx-00", latency_ms=5.0),
        ]
        recs = list(ll.stream_jsonl(lines))
        chain = ll.correlate_trace(recs, "tx-99")
        self.assertEqual([r.service for r in chain], ["edge", "api", "db"])

    def test_40_snapshot_to_dict_json_serializable(self) -> None:
        lines = [self._make_line(latency_ms=15.0 + i) for i in range(12)]
        snap = ll.analyze_jsonl_stream(lines)
        blob = json.dumps(snap.to_dict())
        parsed = json.loads(blob)
        self.assertIn("overall_latency", parsed)
        self.assertIn("slo", parsed)

    def test_41_empty_stream_handled_gracefully(self) -> None:
        snap = ll.analyze_jsonl_stream([])
        self.assertEqual(snap.ingest.parsed_records, 0)
        self.assertEqual(snap.overall_latency.count, 0)
        self.assertTrue(snap.slo.passed)

    def test_42_loglens_cli_pass_and_breach_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_ok = Path(td) / "ok.jsonl"
            p_bad = Path(td) / "bad.jsonl"
            p_ok.write_text("\n".join(self._make_line(latency_ms=20.0) for _ in range(20)), encoding="utf-8")
            p_bad.write_text("\n".join(self._make_line(status=500, level="ERROR", latency_ms=400.0) for _ in range(10)), encoding="utf-8")

            out1 = io.StringIO()
            with redirect_stdout(out1):
                rc1 = ll.main(["--log-file", str(p_ok), "--json"])
            self.assertEqual(rc1, 0)
            self.assertTrue(json.loads(out1.getvalue())["slo"]["passed"])

            out2 = io.StringIO()
            with redirect_stdout(out2):
                rc2 = ll.main(["--log-file", str(p_bad)])
            self.assertEqual(rc2, 2)
            self.assertIn("LOGLENS BREACH", out2.getvalue())

    def test_43_non_secret_key_with_live_credential_warns(self) -> None:
        schema = eg.ConfigSchema.from_dict(SAMPLE_SCHEMA_DICT)
        raw = "\n".join(
            [
                "APP_ENV=production",
                "PORT=8443",
                "WORKERS=4",
                "DEBUG=false",
                "PUBLIC_URL=https://api.example.com",
                "ALERT_EMAIL=ops@example.com",
                "API_SIGNING_SECRET=K9mP4xQ8vR2nL7wZ3jB6tY1cF5hD0sA9",
                "TENANT_PREFIX=prod_01",
            ]
        )
        # Inject an extra non-secret field in a relaxed schema containing a Stripe-like key
        relaxed_dict = json.loads(json.dumps(SAMPLE_SCHEMA_DICT))
        relaxed_dict["fields"]["NOTES"] = {"type": "str", "required": False, "secret": False}
        relaxed = eg.ConfigSchema.from_dict(relaxed_dict)
        rep = eg.validate_config(
            eg.parse_dotenv(raw + "\nNOTES=" + "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWx\n"),
            relaxed,
            environment="production",
        )
        self.assertTrue(rep.passed)
        self.assertGreaterEqual(rep.warning_count, 1)

    def test_44_end_to_end_unified_config_plus_observability_gate(self) -> None:
        schema = eg.ConfigSchema.from_dict(SAMPLE_SCHEMA_DICT)
        env_raw = "\n".join(
            [
                "APP_ENV=production",
                "PORT=8443",
                "WORKERS=12",
                "DEBUG=false",
                "PUBLIC_URL=https://edge.example.com",
                "ALERT_EMAIL=sre@example.com",
                "API_SIGNING_SECRET=R7pK2mN9vQ4xL8wT3cB6zY1hD5sF0aE2",
            ]
        )
        cfg_rep = eg.validate_config(eg.parse_dotenv(env_raw), schema, environment="production")
        self.assertTrue(cfg_rep.passed)

        logs = [
            self._make_line(
                service=f"api-{cfg_rep.coerced['APP_ENV']}",
                latency_ms=18.0 + (i % 10),
                extra_fp=cfg_rep.contract_fingerprint[:12],
            )
            for i in range(50)
        ]
        obs_snap = ll.analyze_jsonl_stream(logs, availability_target=0.995, latency_p99_budget_ms=100.0)
        self.assertTrue(obs_snap.slo.passed)
        self.assertEqual(obs_snap.ingest.parsed_records, 50)


if __name__ == "__main__":
    unittest.main()
