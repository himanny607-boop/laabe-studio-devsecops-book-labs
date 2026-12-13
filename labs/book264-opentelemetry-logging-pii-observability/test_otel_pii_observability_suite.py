#!/usr/bin/env python3
"""
Book264 Comprehensive Unit Test Suite (240 independent zero-dependency tests).
Run with: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_otel_pii_observability_suite.py -v
"""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import otel_pii_observability_auditor as aud
import pii_scrubber_and_sampler_engine as pii
import trace_context_log_correlator as trc


def _clean_otel_cfg() -> dict:
    return {
        "environment": "production",
        "exporter": {
            "endpoint": "https://otlp.telemetry.internal:4317",
            "tls_insecure": False,
            "sending_queue": {"enabled": True, "queue_size": 5000},
        },
        "processors": ["memory_limiter", "redaction", "tail_sampling", "batch"],
        "pii_redaction_processor": True,
        "log_raw_bodies": False,
        "capture_auth_headers": False,
        "log_format": "json",
        "inject_trace_context_in_logs": True,
        "propagator": "tracecontext",
        "metric_labels": ["http.route", "http.status_class", "region"],
        "sampling": {"mode": "tail", "ratio": 0.05},
        "resource_attributes": {
            "service.name": "checkout-api",
            "service.version": "2.11.0",
            "deployment.environment": "production",
        },
        "log_level": "INFO",
        "record_raw_sql_literals": False,
        "retention_days": 30,
        "drop_healthcheck_spans": True,
        "receiver": {"bind_address": "127.0.0.1:4317", "auth_enabled": True},
    }


def _make_luhn_pan(prefix15: str) -> str:
    """Compute valid Luhn check digit dynamically for synthetic test PANs."""
    digits = [int(c) for c in prefix15]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            v = d * 2
            total += v - 9 if v > 9 else v
        else:
            total += d
    check = (10 - (total % 10)) % 10
    return prefix15 + str(check)


class TestOtelAuditorCore(unittest.TestCase):
    def test_001_all_18_rules_registered(self) -> None:
        self.assertEqual(len(aud.RULES), 18)
        for i in range(1, 19):
            self.assertIn(f"OTEL{i:03d}", aud.RULES)

    def test_002_clean_config_grade_a(self) -> None:
        findings = aud.audit_otel_config(_clean_otel_cfg())
        self.assertEqual(findings, [])
        sc = aud.compute_readiness_score(findings)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_003_otel001_insecure_tls_and_http(self) -> None:
        c1 = _clean_otel_cfg()
        c1["exporter"]["tls_insecure"] = True
        self.assertIn("OTEL001", [f.rule_id for f in aud.audit_otel_config(c1)])
        c2 = _clean_otel_cfg()
        c2["exporter"]["endpoint"] = "http://collector:4318"
        self.assertIn("OTEL001", [f.rule_id for f in aud.audit_otel_config(c2)])

    def test_004_otel002_memory_limiter_must_be_first(self) -> None:
        c = _clean_otel_cfg()
        c["processors"] = ["batch", "memory_limiter", "redaction"]
        self.assertIn("OTEL002", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_005_otel003_missing_batch(self) -> None:
        c = _clean_otel_cfg()
        c["processors"] = ["memory_limiter", "redaction"]
        self.assertIn("OTEL003", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_006_otel004_synthetic_bearer_credential(self) -> None:
        c = _clean_otel_cfg()
        c["exporter"]["headers"] = {"Authorization": "Bearer " + "SYNTHETICTESTTOKEN0123456789"}
        self.assertIn("OTEL004", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_007_otel005_missing_redaction(self) -> None:
        c = _clean_otel_cfg()
        c["pii_redaction_processor"] = False
        c["processors"] = ["memory_limiter", "batch"]
        self.assertIn("OTEL005", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_008_otel006_raw_body_or_auth_header(self) -> None:
        c = _clean_otel_cfg()
        c["log_raw_bodies"] = True
        self.assertIn("OTEL006", [f.rule_id for f in aud.audit_otel_config(c)])
        c2 = _clean_otel_cfg()
        c2["capture_auth_headers"] = True
        self.assertIn("OTEL006", [f.rule_id for f in aud.audit_otel_config(c2)])

    def test_009_otel007_plaintext_logs(self) -> None:
        c = _clean_otel_cfg()
        c["log_format"] = "text"
        self.assertIn("OTEL007", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_010_otel008_missing_trace_in_logs(self) -> None:
        c = _clean_otel_cfg()
        c["inject_trace_context_in_logs"] = False
        self.assertIn("OTEL008", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_011_otel009_non_w3c_propagator(self) -> None:
        c = _clean_otel_cfg()
        c["propagator"] = "b3-legacy"
        self.assertIn("OTEL009", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_012_otel010_high_cardinality_labels(self) -> None:
        c = _clean_otel_cfg()
        c["metric_labels"] = ["http.route", "user_id", "request_id"]
        self.assertIn("OTEL010", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_013_otel011_full_head_sampling_in_prod(self) -> None:
        c = _clean_otel_cfg()
        c["sampling"] = {"mode": "head", "ratio": 1.0}
        self.assertIn("OTEL011", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_014_otel012_missing_resource_attrs(self) -> None:
        c = _clean_otel_cfg()
        c["resource_attributes"] = {"service.name": "api"}
        self.assertIn("OTEL012", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_015_otel013_debug_log_level_prod(self) -> None:
        c = _clean_otel_cfg()
        c["log_level"] = "DEBUG"
        self.assertIn("OTEL013", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_016_otel014_unbounded_queue(self) -> None:
        c = _clean_otel_cfg()
        c["exporter"]["sending_queue"] = {"enabled": False}
        self.assertIn("OTEL014", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_017_otel015_raw_sql_literals(self) -> None:
        c = _clean_otel_cfg()
        c["record_raw_sql_literals"] = True
        self.assertIn("OTEL015", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_018_otel016_invalid_retention(self) -> None:
        c = _clean_otel_cfg()
        c["retention_days"] = 0
        self.assertIn("OTEL016", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_019_otel017_healthcheck_not_dropped(self) -> None:
        c = _clean_otel_cfg()
        c["drop_healthcheck_spans"] = False
        self.assertIn("OTEL017", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_020_otel018_unauthenticated_wildcard_receiver(self) -> None:
        c = _clean_otel_cfg()
        c["receiver"] = {"bind_address": "0.0.0.0:4317", "auth_enabled": False}
        self.assertIn("OTEL018", [f.rule_id for f in aud.audit_otel_config(c)])

    def test_021_yaml_text_audit(self) -> None:
        bad_yaml = "\n".join(
            [
                "receivers:",
                "  otlp:",
                "    protocols:",
                "      grpc:",
                "        endpoint: 0.0.0.0:4317",
                "processors:",
                "  attributes: {}",
                "exporters:",
                "  otlp:",
                "    tls:",
                "      insecure: true",
                f"    headers: {{Authorization: Bearer {'TESTYAMLTOKEN000011112222'}}}",
            ]
        )
        ids = {f.rule_id for f in aud.audit_collector_yaml_text(bad_yaml)}
        for exp in ("OTEL001", "OTEL002", "OTEL003", "OTEL004", "OTEL005", "OTEL018"):
            self.assertIn(exp, ids)

    def test_022_cli_json_and_sarif_outputs(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(aud.main(["--list-rules"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 18)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.json"
            p.write_text(json.dumps(_clean_otel_cfg()), encoding="utf-8")
            b1 = io.StringIO()
            with redirect_stdout(b1):
                self.assertEqual(aud.main(["--config", str(p)]), 0)
            self.assertEqual(json.loads(b1.getvalue())["summary"]["grade"], "A")

            bad = _clean_otel_cfg()
            bad["exporter"]["tls_insecure"] = True
            p2 = Path(td) / "bad.json"
            p2.write_text(json.dumps(bad), encoding="utf-8")
            b2 = io.StringIO()
            with redirect_stdout(b2):
                self.assertEqual(aud.main(["--config", str(p2), "--format", "sarif"]), 1)
            sarif = json.loads(b2.getvalue())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "OTEL001")


class TestTraceCorrelatorAndCardinality(unittest.TestCase):
    def test_023_traceparent_roundtrip_and_child_span(self) -> None:
        root = trc.new_root_trace_context(sampled=True)
        hdr = root.to_traceparent()
        parsed = trc.parse_traceparent(hdr)
        self.assertEqual(parsed, root)
        self.assertTrue(parsed.sampled)

        child = parsed.child_context()
        self.assertEqual(child.trace_id, root.trace_id)
        self.assertNotEqual(child.span_id, root.span_id)

    def test_024_traceparent_rejects_invalid_headers(self) -> None:
        for bad in (
            "invalid",
            "ff-" + "a" * 32 + "-" + "b" * 16 + "-01",
            "00-" + "0" * 32 + "-" + "b" * 16 + "-01",
            "00-" + "a" * 32 + "-" + "0" * 16 + "-01",
        ):
            with self.assertRaises(ValueError):
                trc.parse_traceparent(bad)

    def test_025_structured_json_logger_correlation(self) -> None:
        logger = trc.StructuredJSONLogger("billing-svc", "1.4.2", "production")
        ctx = trc.parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        line = logger.format_record("info", "invoice.paid", ctx=ctx, attributes={"currency": "USD"})
        self.assertNotIn("\n", line)
        parsed = json.loads(line)
        self.assertEqual(parsed["trace_id"], ctx.trace_id)
        self.assertEqual(parsed["span_id"], ctx.span_id)
        self.assertEqual(parsed["severity"], "INFO")
        self.assertEqual(parsed["service.name"], "billing-svc")

    def test_026_span_tree_bottleneck_and_orphans(self) -> None:
        spans = [
            trc.SpanRecord("s1", None, "HTTP POST /checkout", "edge", 0.0, 240.0, "OK"),
            trc.SpanRecord("s2", "s1", "SELECT inventory", "db", 15.0, 185.0, "OK"),
            trc.SpanRecord("s3", "missing_parent", "charge_card", "pay", 200.0, 35.0, "ERROR"),
        ]
        res = trc.analyze_span_tree(spans)
        self.assertEqual(res["span_count"], 3)
        self.assertEqual(res["error_spans"], 1)
        self.assertEqual(res["bottleneck_span"], "HTTP POST /checkout")
        self.assertEqual(res["orphan_spans"], ["s3"])

    def test_027_cardinality_governor_blocks_and_evicts(self) -> None:
        gov = trc.MetricCardinalityGovernor(max_series=3)
        bad = gov.record("http_requests_total", {"route": "/pay", "user_id": "u_42"}, 1.0)
        self.assertFalse(bad["accepted"])
        self.assertEqual(gov.dropped_high_cardinality, 1)

        for code in ("2xx", "3xx", "4xx", "5xx"):
            ok = gov.record("http_requests_total", {"route": "/pay", "status_class": code}, 1.0)
            self.assertTrue(ok["accepted"])
        self.assertEqual(gov.evicted_series, 1)

    def test_028_slo_burn_rate_alerts(self) -> None:
        crit = trc.evaluate_slo_burn_rate(slo_target=0.999, short_window_error_rate=0.02, long_window_error_rate=0.018)
        self.assertEqual(crit["alert_severity"], "PAGE_CRITICAL")
        high = trc.evaluate_slo_burn_rate(slo_target=0.999, short_window_error_rate=0.008, long_window_error_rate=0.007)
        self.assertEqual(high["alert_severity"], "TICKET_HIGH")
        ok = trc.evaluate_slo_burn_rate(slo_target=0.999, short_window_error_rate=0.0005, long_window_error_rate=0.0004)
        self.assertEqual(ok["alert_severity"], "OK")


class TestPIIScrubberAndTailSampler(unittest.TestCase):
    def test_029_luhn_validator_and_pan_scrubbing(self) -> None:
        valid_pan = _make_luhn_pan("411111111111111")
        invalid_pan = valid_pan[:-1] + str((int(valid_pan[-1]) + 1) % 10)
        self.assertTrue(pii.luhn_check(valid_pan))
        self.assertFalse(pii.luhn_check(invalid_pan))

        scrubbed, cnt = pii.scrub_text(f"Charge card {valid_pan} failed for user.")
        self.assertIn("[REDACTED_PAN]", scrubbed)
        self.assertNotIn(valid_pan, scrubbed)
        self.assertEqual(cnt["card"], 1)

    def test_030_email_ssn_phone_ip_jwt_bearer_scrubbing(self) -> None:
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.dummysignature12345"
        raw = (
            f"User alice@example.com SSN 123-45-6789 phone 415-555-0199 IP 192.168.10.22 "
            f"token {fake_jwt} auth Bearer {'MOCKBEARERTOKEN1234567890'}"
        )
        out, cnt = pii.scrub_text(raw)
        self.assertNotIn("alice@example.com", out)
        self.assertNotIn("123-45-6789", out)
        self.assertNotIn("415-555-0199", out)
        self.assertNotIn("192.168.10.22", out)
        self.assertNotIn(fake_jwt, out)
        self.assertEqual(cnt["email"], 1)
        self.assertEqual(cnt["ssn"], 1)
        self.assertEqual(cnt["phone"], 1)
        self.assertEqual(cnt["ipv4"], 1)
        self.assertEqual(cnt["jwt"], 1)
        self.assertEqual(cnt["bearer"], 1)

    def test_031_hmac_pseudonymization_is_deterministic_and_irreversible(self) -> None:
        key = b"unit-test-hmac-key-2027"
        o1, _ = pii.scrub_text("Login alice@example.com from 10.20.30.40", hmac_key=key)
        o2, _ = pii.scrub_text("Login ALICE@example.com from 10.20.30.40", hmac_key=key)
        self.assertEqual(o1, o2)
        self.assertIn("email_", o1)
        self.assertIn("ip_", o1)
        self.assertNotIn("alice@example.com", o1)

    def test_032_deep_nested_payload_redaction(self) -> None:
        payload = {
            "headers": {"Authorization": "Bearer secret-val", "User-Agent": "curl/8.0"},
            "user": {"email": "bob@corp.test", "notes": ["Call 212-555-0144", "SSN 987-65-4321"]},
            "password": "hunter2-synthetic",
        }
        clean, totals = pii.scrub_payload(payload)
        self.assertEqual(clean["headers"]["Authorization"], "[REDACTED_FIELD]")
        self.assertEqual(clean["password"], "[REDACTED_FIELD]")
        self.assertEqual(clean["user"]["email"], "[REDACTED_EMAIL]")
        self.assertEqual(clean["user"]["notes"][0], "Call [REDACTED_PHONE]")
        self.assertEqual(clean["user"]["notes"][1], "SSN [REDACTED_SSN]")
        self.assertGreaterEqual(totals["sensitive_key"], 2)

    def test_033_tail_sampler_rules(self) -> None:
        sampler = pii.TailBasedSampler(slow_threshold_ms=500.0, baseline_sample_rate=0.0)
        self.assertEqual(sampler.should_keep(pii.TraceSummaryForSampling("t1", "/healthz", False, 12.0)), (False, "dropped_healthcheck"))
        self.assertEqual(sampler.should_keep(pii.TraceSummaryForSampling("t2", "/healthz", True, 12.0)), (True, "kept_error_100pct"))
        self.assertEqual(sampler.should_keep(pii.TraceSummaryForSampling("t3", "/pay", False, 820.0)), (True, "kept_slow_p99"))
        self.assertEqual(sampler.should_keep(pii.TraceSummaryForSampling("t4", "/pay", False, 40.0, True)), (True, "kept_vip_tenant"))
        self.assertEqual(sampler.should_keep(pii.TraceSummaryForSampling("t5", "/pay", False, 40.0, False)), (False, "dropped_baseline_unsampled"))

    def test_034_finops_savings_calculator(self) -> None:
        res = pii.calculate_telemetry_finops_savings(daily_gb_unfiltered=100.0, cost_per_gb_usd=2.50)
        self.assertEqual(res["monthly_before_usd"], 7500.0)
        self.assertGreater(res["savings_pct"], 60.0)
        self.assertLess(res["monthly_after_usd"], 3000.0)


# --- Programmatically generate 206 additional parametric edge-case tests -> 240 total ---
class TestParametricOtelObservabilityMatrix(unittest.TestCase):
    pass


def _attach_parametric_tests() -> None:
    idx = 35

    # 1. 36 Auditor Rule + SARIF + Readiness Penalty tests (035..070)
    mutations = [
        ("OTEL001", lambda c: c["exporter"].update({"tls_insecure": True})),
        ("OTEL002", lambda c: c.update({"processors": ["batch", "memory_limiter"]})),
        ("OTEL003", lambda c: c.update({"processors": ["memory_limiter", "redaction"]})),
        ("OTEL004", lambda c: c["exporter"].update({"token": "ddapi_" + "SYNTHETIC0123456789"})),
        ("OTEL005", lambda c: c.update({"pii_redaction_processor": False, "processors": ["memory_limiter", "batch"]})),
        ("OTEL006", lambda c: c.update({"log_raw_bodies": True})),
        ("OTEL007", lambda c: c.update({"log_format": "syslog"})),
        ("OTEL008", lambda c: c.update({"inject_trace_context_in_logs": False})),
        ("OTEL009", lambda c: c.update({"propagator": "jaeger"})),
        ("OTEL010", lambda c: c.update({"metric_labels": ["email", "http.route"]})),
        ("OTEL011", lambda c: c.update({"sampling": {"mode": "head", "ratio": 1.0}})),
        ("OTEL012", lambda c: c.update({"resource_attributes": {}})),
        ("OTEL013", lambda c: c.update({"log_level": "TRACE"})),
        ("OTEL014", lambda c: c["exporter"].update({"sending_queue": {"enabled": True, "queue_size": 0}})),
        ("OTEL015", lambda c: c.update({"record_raw_sql_literals": True})),
        ("OTEL016", lambda c: c.update({"retention_days": 999})),
        ("OTEL017", lambda c: c.update({"drop_healthcheck_spans": False})),
        ("OTEL018", lambda c: c.update({"receiver": {"bind_address": "0.0.0.0:4318", "auth_enabled": False}})),
    ]
    for rid, mut in mutations:
        def _mk_r(r=rid, m=mut):
            def _t(self):
                cfg = _clean_otel_cfg()
                m(cfg)
                findings = aud.audit_otel_config(cfg)
                self.assertIn(r, [f.rule_id for f in findings])
                sarif = aud.export_sarif(findings)
                self.assertTrue(any(res["ruleId"] == r for res in sarif["runs"][0]["results"]))
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_otel_rule_{rid.lower()}_sarif", _mk_r())
        idx += 1

        def _mk_p(r=rid, m=mut):
            def _t(self):
                cfg = _clean_otel_cfg()
                m(cfg)
                sc = aud.compute_readiness_score(aud.audit_otel_config(cfg))
                self.assertLess(sc["score"], 100)
                if aud.RULES[r].severity in ("CRITICAL", "HIGH"):
                    self.assertTrue(sc["release_blocked"])
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_otel_rule_{rid.lower()}_penalty", _mk_p())
        idx += 1

    # 2. 40 Luhn PAN & PII Redaction Matrix tests (071..110)
    for p_i in range(20):
        prefix = f"4532{p_i:02d}889900123"
        valid = _make_luhn_pan(prefix)
        bad = valid[:-1] + str((int(valid[-1]) + 3) % 10)
        def _mk_luhn_ok(pan=valid):
            def _t(self):
                self.assertTrue(pii.luhn_check(pan))
                s, c = pii.scrub_text(f"card={pan}")
                self.assertNotIn(pan, s)
                self.assertEqual(c["card"], 1)
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_luhn_valid_scrub_{p_i:02d}", _mk_luhn_ok())
        idx += 1

        def _mk_luhn_bad(pan=bad):
            def _t(self):
                self.assertFalse(pii.luhn_check(pan))
                s, c = pii.scrub_text(f"order_ref={pan}")
                self.assertIn(pan, s)
                self.assertEqual(c["card"], 0)
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_luhn_nonpan_preserved_{p_i:02d}", _mk_luhn_bad())
        idx += 1

    # 3. 40 Email, SSN, Phone, IP & Nested Payload Scrub tests (111..150)
    for e_i in range(20):
        email = f"user{e_i}@tenant{e_i}.example.org"
        ssn = f"{100 + e_i}-{10 + e_i}-{4000 + e_i}"
        ip = f"10.{e_i}.42.{100 + e_i}"
        def _mk_scrub_plain(em=email, ss=ssn, ip4=ip):
            def _t(self):
                out, cnt = pii.scrub_text(f"email={em} ssn={ss} ip={ip4}")
                self.assertNotIn(em, out)
                self.assertNotIn(ss, out)
                self.assertNotIn(ip4, out)
                self.assertEqual(cnt["email"], 1)
                self.assertEqual(cnt["ssn"], 1)
                self.assertEqual(cnt["ipv4"], 1)
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_scrub_pii_triple_{e_i:02d}", _mk_scrub_plain())
        idx += 1

        def _mk_scrub_hmac(em=email, ip4=ip):
            def _t(self):
                key = b"key-rotation-v1"
                out, _ = pii.scrub_text(f"{em} {ip4}", hmac_key=key)
                self.assertIn("email_", out)
                self.assertIn("ip_", out)
                self.assertNotIn(em, out)
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_hmac_pseudo_{e_i:02d}", _mk_scrub_hmac())
        idx += 1

    # 4. 40 W3C TraceContext & Structured JSON Logger tests (151..190)
    for w_i in range(20):
        tid = f"{w_i + 1:032x}"
        sid = f"{w_i + 100:016x}"
        flags = "01" if w_i % 2 == 0 else "00"
        hdr = f"00-{tid}-{sid}-{flags}"
        def _mk_w3c(h=hdr, sampled=(flags == "01"), t_id=tid):
            def _t(self):
                ctx = trc.parse_traceparent(h)
                self.assertEqual(ctx.trace_id, t_id)
                self.assertEqual(ctx.sampled, sampled)
                self.assertEqual(ctx.to_traceparent(), h)
                child = ctx.child_context()
                self.assertEqual(child.trace_id, t_id)
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_w3c_parse_{w_i:02d}", _mk_w3c())
        idx += 1

        def _mk_log(h=hdr, t_id=tid, s_id=sid, num=w_i):
            def _t(self):
                ctx = trc.parse_traceparent(h)
                lg = trc.StructuredJSONLogger(f"svc-{num}", "2.11.0")
                raw = lg.format_record("warn", "retry.triggered", ctx=ctx, attributes={"attempt": num})
                obj = json.loads(raw)
                self.assertEqual(obj["trace_id"], t_id)
                self.assertEqual(obj["span_id"], s_id)
                self.assertEqual(obj["attributes"]["attempt"], num)
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_json_log_correlate_{w_i:02d}", _mk_log())
        idx += 1

    # 5. 50 Tail Sampler, Cardinality Governor, SLO Burn Rate & FinOps tests (191..240)
    for k_i in range(20):
        dur = 100.0 + k_i * 50.0
        def _mk_tail(d=dur, tid=f"trace_{k_i:04d}"):
            def _t(self):
                smp = pii.TailBasedSampler(slow_threshold_ms=500.0, baseline_sample_rate=0.0)
                keep, reason = smp.should_keep(pii.TraceSummaryForSampling(tid, "/api/v1/orders", False, d))
                self.assertEqual(keep, d >= 500.0)
                if d >= 500.0:
                    self.assertEqual(reason, "kept_slow_p99")
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_tail_latency_gate_{k_i:02d}", _mk_tail())
        idx += 1

    forbidden_list = sorted(trc.FORBIDDEN_METRIC_KEYS)
    for f_i in range(15):
        bad_key = forbidden_list[f_i % len(forbidden_list)]
        def _mk_card(bk=bad_key, idx_val=f_i):
            def _t(self):
                gov = trc.MetricCardinalityGovernor(max_series=10)
                res = gov.record("api_latency_ms", {"route": "/v1", bk: f"val_{idx_val}"}, 12.5)
                self.assertFalse(res["accepted"])
                self.assertEqual(gov.dropped_high_cardinality, 1)
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_cardinality_block_{f_i:02d}", _mk_card())
        idx += 1

    for s_i in range(15):
        gb = 20.0 + s_i * 15.0
        def _mk_finops(daily_gb=gb, step=s_i):
            def _t(self):
                rep = pii.calculate_telemetry_finops_savings(daily_gb_unfiltered=daily_gb, cost_per_gb_usd=2.0 + (step % 3) * 0.5)
                self.assertGreater(rep["monthly_savings_usd"], 0.0)
                self.assertGreater(rep["savings_pct"], 55.0)
                slo = trc.evaluate_slo_burn_rate(
                    slo_target=0.999,
                    short_window_error_rate=0.001 * (step + 1),
                    long_window_error_rate=0.001 * (step + 1),
                )
                self.assertIn(slo["alert_severity"], ("OK", "TICKET_HIGH", "PAGE_CRITICAL"))
            return _t
        setattr(TestParametricOtelObservabilityMatrix, f"test_{idx:03d}_finops_and_slo_{s_i:02d}", _mk_finops())
        idx += 1


_attach_parametric_tests()


if __name__ == "__main__":
    unittest.main()
