"""Comprehensive 34-case unittest suite for observability_engine.py.

Runs 100% offline using Python 3 standard library only, including a real
local loopback ThreadingHTTPServer for HTTP/TCP heartbeat probing drills.

Execute without writing bytecode:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_observability_engine.py
"""

from __future__ import annotations

import contextlib
import datetime
import http.server
import json
import os
import pathlib
import socket
import sqlite3
import stat
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET

import observability_engine as oe


class _ControllableHandler(http.server.BaseHTTPRequestHandler):
    """Loopback HTTP server handler simulating healthy, 503, slow, and flaky routes."""

    flaky_attempts = 0

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/fail503":
            body = b"Service Unavailable"
            self.send_response(503)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/slow":
            time.sleep(0.28)
            body = b"slow-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/flaky":
            type(self).flaky_attempts += 1
            if type(self).flaky_attempts == 1:
                self.send_response(502)
                self.end_headers()
                self.wfile.write(b"Bad Gateway")
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"recovered")
        else:
            self.send_response(404)
            self.end_headers()


class TestHeartbeatProber(unittest.TestCase):
    """Real loopback HTTP & TCP probing, timeout, retry, and hysteresis tests."""

    server: http.server.ThreadingHTTPServer
    thread: threading.Thread
    port: int

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ControllableHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2.0)

    def test_01_http_200_healthy_probe(self) -> None:
        prober = oe.HeartbeatProber(clock=lambda: 1000.0, sleeper=lambda _: None)
        cfg = oe.ProbeConfig(name="api-ok", url=f"http://127.0.0.1:{self.port}/health")
        sample = prober.probe(cfg)
        self.assertTrue(sample.ok)
        self.assertEqual(sample.status_code, 200)
        self.assertEqual(sample.state, "UP")
        self.assertGreaterEqual(sample.latency_ms, 0.0)

    def test_02_http_503_failure_and_hysteresis_down(self) -> None:
        ticks = iter([1000.0, 1010.0, 1020.0, 1030.0])
        prober = oe.HeartbeatProber(clock=lambda: next(ticks), sleeper=lambda _: None)
        fail_cfg = oe.ProbeConfig(
            name="api-hyst",
            url=f"http://127.0.0.1:{self.port}/fail503",
            retries=0,
            fail_threshold=2,
            recover_threshold=2,
        )
        ok_cfg = oe.ProbeConfig(
            name="api-hyst",
            url=f"http://127.0.0.1:{self.port}/health",
            retries=0,
            fail_threshold=2,
            recover_threshold=2,
        )
        # First failure transitions UP -> DEGRADED (hysteresis prevents instant DOWN)
        s1 = prober.probe(fail_cfg)
        self.assertFalse(s1.ok)
        self.assertEqual(s1.status_code, 503)
        self.assertEqual(s1.state, "DEGRADED")
        # Second consecutive failure reaches fail_threshold -> DOWN
        s2 = prober.probe(fail_cfg)
        self.assertEqual(s2.state, "DOWN")
        # Single recovery stays DOWN until recover_threshold=2
        s3 = prober.probe(ok_cfg)
        self.assertTrue(s3.ok)
        self.assertEqual(s3.state, "DOWN")
        # Second consecutive recovery returns to UP
        s4 = prober.probe(ok_cfg)
        self.assertEqual(s4.state, "UP")

    def test_03_http_timeout_exceeded(self) -> None:
        prober = oe.HeartbeatProber(clock=lambda: 2000.0, sleeper=lambda _: None)
        cfg = oe.ProbeConfig(
            name="api-timeout",
            url=f"http://127.0.0.1:{self.port}/slow",
            timeout_s=0.06,
            retries=0,
            fail_threshold=1,
        )
        sample = prober.probe(cfg)
        self.assertFalse(sample.ok)
        self.assertEqual(sample.status_code, 0)
        self.assertEqual(sample.state, "DOWN")
        self.assertTrue(sample.error_msg)

    def test_04_http_slow_latency_marks_degraded(self) -> None:
        prober = oe.HeartbeatProber(clock=lambda: 2100.0, sleeper=lambda _: None)
        cfg = oe.ProbeConfig(
            name="api-slow",
            url=f"http://127.0.0.1:{self.port}/slow",
            timeout_s=2.0,
            degraded_latency_ms=100.0,
        )
        sample = prober.probe(cfg)
        self.assertTrue(sample.ok)
        self.assertEqual(sample.state, "DEGRADED")
        self.assertGreaterEqual(sample.latency_ms, 100.0)

    def test_05_http_retry_succeeds_on_second_attempt(self) -> None:
        _ControllableHandler.flaky_attempts = 0
        prober = oe.HeartbeatProber(clock=lambda: 2200.0, sleeper=lambda _: None)
        cfg = oe.ProbeConfig(
            name="api-flaky",
            url=f"http://127.0.0.1:{self.port}/flaky",
            retries=2,
            retry_backoff_s=0.01,
        )
        sample = prober.probe(cfg)
        self.assertTrue(sample.ok)
        self.assertEqual(sample.attempts, 2)
        self.assertEqual(sample.state, "UP")

    def test_06_tcp_connect_probe_open_port(self) -> None:
        prober = oe.HeartbeatProber(clock=lambda: 2300.0, sleeper=lambda _: None)
        cfg = oe.ProbeConfig(
            name="tcp-loopback",
            url=f"tcp://127.0.0.1:{self.port}",
            probe_type="tcp",
            timeout_s=1.0,
        )
        sample = prober.probe(cfg)
        self.assertTrue(sample.ok)
        self.assertEqual(sample.state, "UP")

    def test_07_tcp_connect_probe_closed_port_fails(self) -> None:
        # Allocate an ephemeral unused port by binding and closing
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]
        prober = oe.HeartbeatProber(clock=lambda: 2400.0, sleeper=lambda _: None)
        cfg = oe.ProbeConfig(
            name="tcp-closed",
            url=f"tcp://127.0.0.1:{closed_port}",
            probe_type="tcp",
            timeout_s=0.5,
            retries=0,
            fail_threshold=1,
        )
        sample = prober.probe(cfg)
        self.assertFalse(sample.ok)
        self.assertEqual(sample.state, "DOWN")


class TestTLSCertAuditor(unittest.TestCase):
    """Offline deterministic X.509 expiry tier, SAN, and TLS protocol checks."""

    def setUp(self) -> None:
        self.auditor = oe.TLSCertAuditor(notice_days=30, warning_days=14, critical_days=7)
        self.now = datetime.datetime(2026, 12, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)

    def _meta(
        self,
        days_ahead: float,
        hostname: str = "api.example.com",
        sans: tuple[str, ...] = ("api.example.com", "*.example.com"),
        tls_version: str = "TLSv1.3",
    ) -> oe.TLSCertMetadata:
        return oe.TLSCertMetadata(
            hostname=hostname,
            port=443,
            subject_cn=hostname,
            issuer_cn="Let's Encrypt E5",
            not_after_utc=self.now + datetime.timedelta(days=days_ahead),
            san_dns_names=sans,
            tls_version=tls_version,
            cipher_name="TLS_AES_256_GCM_SHA384",
        )

    def test_08_tls_healthy_above_30_days(self) -> None:
        report = self.auditor.evaluate_metadata(self._meta(45), now_utc=self.now)
        self.assertEqual(report.severity, "OK")
        self.assertTrue(report.san_valid)
        self.assertTrue(report.protocol_safe)
        self.assertEqual(report.issues, ())

    def test_09_tls_notice_tier_30_days(self) -> None:
        report = self.auditor.evaluate_metadata(self._meta(25), now_utc=self.now)
        self.assertEqual(report.severity, "NOTICE")
        self.assertAlmostEqual(report.days_remaining, 25.0, places=2)

    def test_10_tls_warning_tier_14_days(self) -> None:
        report = self.auditor.evaluate_metadata(self._meta(10), now_utc=self.now)
        self.assertEqual(report.severity, "WARNING")

    def test_11_tls_critical_tier_7_days_and_expired(self) -> None:
        rep_soon = self.auditor.evaluate_metadata(self._meta(3), now_utc=self.now)
        rep_exp = self.auditor.evaluate_metadata(self._meta(-2), now_utc=self.now)
        self.assertEqual(rep_soon.severity, "CRITICAL")
        self.assertEqual(rep_exp.severity, "CRITICAL")
        self.assertLess(rep_exp.days_remaining, 0)

    def test_12_tls_wildcard_san_and_mismatch_detection(self) -> None:
        self.assertTrue(oe.TLSCertAuditor.match_hostname_san("edge.example.com", ("*.example.com",)))
        # RFC wildcard must not match multi-level subdomains
        self.assertFalse(
            oe.TLSCertAuditor.match_hostname_san("a.b.example.com", ("*.example.com",))
        )
        rep_bad = self.auditor.evaluate_metadata(
            self._meta(60, hostname="rogue.other.org", sans=("api.example.com",)),
            now_utc=self.now,
        )
        self.assertFalse(rep_bad.san_valid)
        self.assertEqual(rep_bad.severity, "CRITICAL")

    def test_13_tls_deprecated_protocol_warning(self) -> None:
        rep = self.auditor.evaluate_metadata(
            self._meta(60, tls_version="TLSv1.1"), now_utc=self.now
        )
        self.assertFalse(rep.protocol_safe)
        self.assertEqual(rep.severity, "WARNING")

    def test_14_x509_not_after_string_parsing(self) -> None:
        dt = oe.TLSCertAuditor.parse_x509_not_after("May 12 23:59:59 2027 GMT")
        self.assertEqual(dt.year, 2027)
        self.assertEqual(dt.month, 5)
        self.assertEqual(dt.tzinfo, datetime.timezone.utc)


class TestLogParserAndTailer(unittest.TestCase):
    """Nginx combined, structured JSONL parsing, and inode-aware log rotation."""

    def test_15_parse_nginx_combined_with_request_time(self) -> None:
        parser = oe.LogParser()
        line = (
            '203.0.113.42 - - [10/Dec/2026:14:22:05 +0000] '
            '"GET /v1/orders?page=2 HTTP/1.1" 200 4120 '
            '"https://app.example.com/" "curl/8.6.0" rt=0.145\n'
        )
        entry = parser.parse_line(line)
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry.source_format, "nginx")
        self.assertEqual(entry.status, 200)
        self.assertEqual(entry.bytes_sent, 4120)
        self.assertAlmostEqual(entry.latency_ms, 145.0, places=2)
        self.assertEqual(parser.stats.nginx_parsed, 1)

    def test_16_parse_jsonl_structured_record(self) -> None:
        parser = oe.LogParser()
        line = json.dumps(
            {
                "ts": "2026-12-10T14:25:00Z",
                "client_ip": "198.51.100.7",
                "method": "post",
                "path": "/v1/checkout",
                "status": 503,
                "latency_ms": 912.4,
                "bytes_sent": 210,
                "message": "upstream pool exhausted",
            }
        )
        entry = parser.parse_line(line)
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry.source_format, "jsonl")
        self.assertEqual(entry.method, "POST")
        self.assertEqual(entry.status, 503)
        self.assertEqual(entry.level, "ERROR")
        self.assertEqual(parser.stats.jsonl_parsed, 1)

    def test_17_malformed_lines_counted_without_crash(self) -> None:
        parser = oe.LogParser()
        self.assertIsNone(parser.parse_line("corrupted-non-nginx-garbage"))
        self.assertIsNone(parser.parse_line("{bad-json"))
        self.assertEqual(parser.stats.malformed_lines, 2)
        self.assertEqual(parser.stats.total_lines, 2)

    def test_18_rotating_log_tailer_handles_partial_and_inode_swap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = pathlib.Path(tmp) / "access.log"
            log_file.write_text("line1\npartial", encoding="utf-8")
            tailer = oe.RotatingLogTailer(log_file)
            batch1 = tailer.read_new_lines()
            self.assertEqual(batch1, ["line1\n"])

            # Complete the partial line
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write("_done\n")
            batch2 = tailer.read_new_lines()
            self.assertEqual(batch2, ["partial_done\n"])

            # Simulate logrotate rename + fresh file (new inode)
            rotated = pathlib.Path(tmp) / "access.log.1"
            log_file.rename(rotated)
            log_file.write_text("fresh_after_rotate\n", encoding="utf-8")
            batch3 = tailer.read_new_lines()
            self.assertEqual(batch3, ["fresh_after_rotate\n"])

    def test_19_rotating_log_tailer_handles_copytruncate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = pathlib.Path(tmp) / "app.jsonl"
            log_file.write_text("first_long_log_line_000001\nsecond_long_log_line_000002\n", encoding="utf-8")
            tailer = oe.RotatingLogTailer(log_file)
            self.assertEqual(len(tailer.read_new_lines()), 2)
            # Truncate in place (same inode, smaller size)
            log_file.write_text("short\n", encoding="utf-8")
            self.assertEqual(tailer.read_new_lines(), ["short\n"])


class TestAnomalyDetector(unittest.TestCase):
    """Statistical Z-Score, EWMA drift, 5xx surge, and p99 latency detection."""

    def test_20_stable_baseline_zero_false_positives(self) -> None:
        det = oe.AnomalyDetector(window_size=20, min_samples=8, zscore_threshold=3.0)
        baseline = [42.0, 44.0, 41.0, 43.0, 45.0, 42.5, 43.5, 41.8, 44.2, 42.9, 43.1, 42.2]
        alerts = []
        for val in baseline:
            alerts.extend(det.observe_metric("api_ms", val))
        self.assertEqual(alerts, [])

    def test_21_zscore_spike_detection(self) -> None:
        det = oe.AnomalyDetector(window_size=20, min_samples=8, zscore_threshold=3.0)
        for val in [50.0, 52.0, 49.0, 51.0, 50.5, 49.5, 51.2, 50.1, 49.8, 50.4]:
            det.observe_metric("api_ms", val)
        alerts = det.observe_metric("api_ms", 190.0)
        detectors = {a.detector for a in alerts}
        self.assertIn("zscore", detectors)

    def test_22_ewma_gradual_drift_detection(self) -> None:
        det = oe.AnomalyDetector(
            window_size=40,
            min_samples=8,
            zscore_threshold=6.0,
            ewma_alpha=0.35,
            ewma_drift_ratio=1.45,
        )
        for _ in range(15):
            det.observe_metric("db_ms", 40.0)
        drift_found = False
        for step in range(1, 15):
            alerts = det.observe_metric("db_ms", 40.0 + step * 12.0)
            if any(a.detector == "ewma_drift" for a in alerts):
                drift_found = True
                break
        self.assertTrue(drift_found)

    def test_23_http_5xx_surge_and_p99_breach(self) -> None:
        det = oe.AnomalyDetector(
            window_size=20,
            min_samples=8,
            error_window_size=10,
            error_5xx_rate_threshold=0.20,
            p99_latency_threshold_ms=300.0,
        )
        for i in range(8):
            entry = oe.LogEntry(
                ts=1000.0 + i,
                source_format="nginx",
                client_ip="10.0.0.1",
                method="GET",
                path="/",
                status=200,
                bytes_sent=512,
                latency_ms=45.0,
            )
            self.assertEqual(det.observe_log(entry), [])

        # Inject two 503 slow failures -> 2/10 = 20% 5xx surge + p99 breach
        alerts = []
        for i in range(2):
            bad = oe.LogEntry(
                ts=1010.0 + i,
                source_format="nginx",
                client_ip="10.0.0.1",
                method="GET",
                path="/",
                status=503,
                bytes_sent=128,
                latency_ms=420.0,
            )
            alerts.extend(det.observe_log(bad))
        found = {a.detector for a in alerts}
        self.assertIn("http_5xx_surge", found)
        self.assertIn("p99_breach", found)

    def test_24_compute_percentile_linear_interpolation(self) -> None:
        vals = [10.0, 20.0, 30.0, 40.0, 50.0]
        self.assertAlmostEqual(oe.compute_percentile(vals, 50.0), 30.0)
        self.assertAlmostEqual(oe.compute_percentile(vals, 95.0), 48.0)
        self.assertAlmostEqual(oe.compute_percentile([], 99.0), 0.0)


class TestTimeSeriesStore(unittest.TestCase):
    """SQLite WAL, STRICT schema, concurrency, rollups, SLA math & pruning."""

    def test_25_sqlite_wal_mode_and_strict_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = oe.TimeSeriesStore(pathlib.Path(tmp) / "metrics.db")
            self.assertEqual(store.journal_mode(), "wal")
            # Verify STRICT rejects non-numeric latency_ms
            with contextlib.closing(sqlite3.connect(str(store.db_path))) as conn:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        "INSERT INTO raw_probes(target, ts, ok, status_code, latency_ms, state, error_msg) "
                        "VALUES ('t1', 100.0, 1, 200, 'not-a-float', 'UP', '')"
                    )

    def test_26_concurrent_wal_writes_from_multiple_threads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = oe.TimeSeriesStore(pathlib.Path(tmp) / "concurrent.db")
            errors: list[Exception] = []

            def worker(wid: int) -> None:
                try:
                    batch = [
                        oe.ProbeSample(
                            target=f"svc-{wid}",
                            ts=1700000000.0 + i,
                            ok=True,
                            status_code=200,
                            latency_ms=20.0 + i,
                            state="UP",
                        )
                        for i in range(25)
                    ]
                    store.record_probes_batch(batch)
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(w,)) for w in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            with contextlib.closing(sqlite3.connect(str(store.db_path))) as conn:
                cnt = conn.execute("SELECT COUNT(*) FROM raw_probes").fetchone()[0]
            self.assertEqual(cnt, 150)

    def test_27_minute_and_hour_rollup_aggregation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = oe.TimeSeriesStore(pathlib.Path(tmp) / "rollups.db")
            base = 1700002800.0  # Aligned to hour boundary (divisible by 3600)
            samples = [
                oe.ProbeSample("edge", base + 5, True, 200, 30.0, "UP"),
                oe.ProbeSample("edge", base + 25, True, 200, 50.0, "UP"),
                oe.ProbeSample("edge", base + 75, False, 503, 120.0, "DEGRADED"),
                oe.ProbeSample("edge", base + 3610, True, 200, 40.0, "UP"),
            ]
            store.record_probes_batch(samples)
            m_count = store.rollup_to_minutes()
            h_count = store.rollup_to_hours()
            self.assertEqual(m_count, 3)
            self.assertEqual(h_count, 2)
            m_rows = store.fetch_rollups("rollup_minute", "edge")
            self.assertEqual(m_rows[0]["sample_count"], 2)
            self.assertEqual(m_rows[0]["ok_count"], 2)
            self.assertAlmostEqual(m_rows[0]["avg_latency_ms"], 40.0)

    def test_28_sla_99_9_error_budget_and_retention_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = oe.TimeSeriesStore(pathlib.Path(tmp) / "sla.db")
            # 999 ok + 1 fail = 99.9% exact availability -> 0% budget remaining
            samples = [
                oe.ProbeSample("checkout", 1000.0 + i, True, 200, 20.0 + (i % 50), "UP")
                for i in range(999)
            ]
            samples.append(oe.ProbeSample("checkout", 2000.0, False, 503, 950.0, "DOWN"))
            store.record_probes_batch(samples)
            summary = store.compute_sla_summary("checkout", target_sla_pct=99.9)
            self.assertEqual(summary.total_probes, 1000)
            self.assertAlmostEqual(summary.availability_pct, 99.9, places=3)
            self.assertAlmostEqual(summary.monthly_budget_minutes, 43.83, places=1)
            self.assertAlmostEqual(summary.budget_remaining_pct, 0.0, places=1)

            pruned = store.prune_retention(raw_cutoff_ts=1500.0)
            self.assertEqual(pruned, 500)


class TestAlertDeduplicator(unittest.TestCase):
    """Deduplication, cooldown suppression, silence windows, recovery, HMAC & audit."""

    def test_29_new_incident_cooldown_and_severity_escalation(self) -> None:
        dedup = oe.AlertDeduplicator(cooldown_s=300.0)
        e1 = oe.AlertEvent("api", "heartbeat", "WARNING", "Slow responses", ts=1000.0)
        d1 = dedup.evaluate(e1)
        self.assertTrue(d1.should_dispatch)
        self.assertEqual(d1.reason, "new_incident")

        # Duplicate within cooldown -> suppressed
        e2 = oe.AlertEvent("api", "heartbeat", "WARNING", "Still slow", ts=1120.0)
        d2 = dedup.evaluate(e2)
        self.assertFalse(d2.should_dispatch)
        self.assertEqual(d2.reason, "suppressed_cooldown")

        # Severity escalation bypasses cooldown immediately
        e3 = oe.AlertEvent("api", "heartbeat", "CRITICAL", "Endpoint DOWN", ts=1150.0)
        d3 = dedup.evaluate(e3)
        self.assertTrue(d3.should_dispatch)
        self.assertEqual(d3.reason, "severity_escalated")

        # After cooldown expires -> re-notify
        e4 = oe.AlertEvent("api", "heartbeat", "CRITICAL", "Still DOWN", ts=1500.0)
        d4 = dedup.evaluate(e4)
        self.assertTrue(d4.should_dispatch)
        self.assertEqual(d4.reason, "cooldown_expired_renotify")

    def test_30_maintenance_silence_and_recovery_emission(self) -> None:
        dedup = oe.AlertDeduplicator(cooldown_s=300.0)
        dedup.add_maintenance_window(
            oe.MaintenanceWindow(
                target_pattern="db-primary",
                start_ts=2000.0,
                end_ts=2600.0,
                reason="SQLite VACUUM window",
            )
        )
        silenced = dedup.evaluate(
            oe.AlertEvent("db-primary", "heartbeat", "CRITICAL", "Down during maint", ts=2200.0)
        )
        self.assertFalse(silenced.should_dispatch)
        self.assertIn("silenced_maintenance", silenced.reason)

        # Outside maintenance -> fires and then recovers cleanly
        fired = dedup.evaluate(
            oe.AlertEvent("db-primary", "heartbeat", "CRITICAL", "Down after maint", ts=2700.0)
        )
        self.assertTrue(fired.should_dispatch)
        rec = dedup.evaluate(
            oe.AlertEvent("db-primary", "heartbeat", "INFO", "Recovered", ts=2760.0, resolved=True)
        )
        self.assertTrue(rec.should_dispatch)
        self.assertEqual(rec.reason, "recovery_emitted")
        # Redundant recovery does not spam
        rec2 = dedup.evaluate(
            oe.AlertEvent("db-primary", "heartbeat", "INFO", "Recovered", ts=2790.0, resolved=True)
        )
        self.assertFalse(rec2.should_dispatch)

    def test_31_hmac_webhook_signature_verify_and_tamper_reject(self) -> None:
        dedup = oe.AlertDeduplicator()
        decision = dedup.evaluate(
            oe.AlertEvent("edge", "tls_expiry", "CRITICAL", "Expires in 5d", ts=3000.0)
        )
        salt = "local-unit-test-verifier-salt-2026"
        payload, headers = dedup.build_signed_webhook_payload(decision, hmac_signing_salt=salt)
        sig = headers["X-Observability-Signature"]
        self.assertTrue(dedup.verify_webhook_signature(payload, sig, hmac_signing_salt=salt))
        self.assertFalse(
            dedup.verify_webhook_signature(payload + b" ", sig, hmac_signing_salt=salt)
        )
        self.assertFalse(dedup.verify_webhook_signature(payload, "sha256=deadbeef", salt))

    def test_32_offline_audit_log_posix_0600_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_file = pathlib.Path(tmp) / "alerts_audit.jsonl"
            dedup = oe.AlertDeduplicator()
            decision = dedup.evaluate(
                oe.AlertEvent("worker", "log_anomaly", "WARNING", "5xx spike", ts=4000.0)
            )
            dedup.write_offline_audit(audit_file, decision)
            mode = stat.S_IMODE(os.stat(audit_file).st_mode)
            self.assertEqual(mode, 0o600)
            loaded = json.loads(audit_file.read_text(encoding="utf-8").strip())
            self.assertEqual(loaded["target"], "worker")
            self.assertEqual(loaded["fingerprint"], decision.fingerprint)


class TestStaticWarRoomGenerator(unittest.TestCase):
    """Self-contained HTML5 dashboard, inline SVG chart, XSS safety & atomic write."""

    def _sample_data(self) -> oe.WarRoomData:
        sla = oe.SLASummary(
            target="api-gateway <prod>",
            total_probes=1000,
            ok_probes=999,
            availability_pct=99.9,
            target_sla_pct=99.9,
            monthly_budget_minutes=43.83,
            estimated_downtime_minutes=43.83,
            budget_remaining_pct=0.0,
            p50_ms=34.2,
            p95_ms=118.4,
            p99_ms=245.1,
        )
        daily = tuple(
            oe.DailyUptimeCell(
                f"2026-09-{(i % 28) + 1:02d}",
                None if i == 0 else (99.99 if i % 10 else 98.5),
            )
            for i in range(90)
        )
        points = tuple((f"12:{i:02d}", 30.0 + (i * 7) % 140) for i in range(15))
        incidents = (
            {
                "ts": "2026-12-08T10:00:00Z",
                "target": "api-gateway",
                "severity": "CRITICAL",
                "summary": "<script>alert(1)</script> 503 burst",
            },
        )
        return oe.WarRoomData(
            title="Local-First Uptime War-Room",
            generated_at_iso="2026-12-08T21:00:00Z",
            sla_summaries=(sla,),
            latency_points_ms=points,
            daily_uptime=daily,
            incidents=incidents,
        )

    def test_33_war_room_html_svg_xss_and_zero_external_assets(self) -> None:
        gen = oe.StaticWarRoomGenerator()
        html_doc = gen.render_html(self._sample_data(), p95_threshold_ms=200.0)
        self.assertIn("<!DOCTYPE html>", html_doc)
        self.assertIn("<svg ", html_doc)
        self.assertIn("<polyline ", html_doc)
        self.assertEqual(html_doc.count('class="u-bar '), 90)
        # Verify XSS escaping
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)
        self.assertIn("api-gateway &lt;prod&gt;", html_doc)
        # Verify zero external script/stylesheet links
        self.assertNotIn("https://", html_doc)
        self.assertNotIn("http://", html_doc)
        # Extract inline SVG and verify strict XML well-formedness
        svg_start = html_doc.index("<svg ")
        svg_end = html_doc.index("</svg>") + len("</svg>")
        ET.fromstring(html_doc[svg_start:svg_end])

    def test_34_war_room_atomic_file_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "status" / "index.html"
            gen = oe.StaticWarRoomGenerator()
            written = gen.write_war_room(out_path, self._sample_data())
            self.assertTrue(written.exists())
            self.assertGreater(written.stat().st_size, 2000)
            self.assertFalse(out_path.with_suffix(".tmp").exists())


if __name__ == "__main__":
    unittest.main()
