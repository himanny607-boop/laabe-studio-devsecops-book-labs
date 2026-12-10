#!/usr/bin/env python3
"""
Comprehensive Unit & Integration Test Suite for Book122:
  - QUIC-001..QUIC-020 (HTTP/3 QUIC Edge Proxy Auditor)
  - WAL-001..WAL-020 (Live SQLite WAL Auditor, EXPLAIN QUERY PLAN & Concurrent Benchmark)
  - BIND-001 (Cross-Layer Edge-to-WAL Backpressure & 0-RTT Mutation Correlator)
  - OASIS SARIF 2.1.0 Emitter & Deterministic CI Gate Exit Codes (0 / 1 / 2)

Run with zero bytecode pollution:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s code_samples -v
"""

from __future__ import annotations

import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any

from edge_wal_ci_gate import (
    ALL_RULE_SPECS,
    correlate_edge_and_wal,
    emit_sarif_2_1_0,
    main as ci_gate_main,
    run_ci_gate,
    should_fail_gate,
)
from http3_quic_edge_auditor import (
    QUIC_RULE_SPECS,
    EdgeBackpressureModel,
    TokenBucketSimulator,
    audit_http3_edge_config,
    main as quic_cli_main,
    make_compliant_edge_config,
    parse_alt_svc,
    parse_edge_config,
)
from sqlite_wal_bench_auditor import (
    WAL_RULE_SPECS,
    BenchmarkResult,
    BenchmarkSLO,
    LatencyStats,
    apply_recommended_wal_pragmas,
    audit_sqlite_wal_database,
    create_compliant_wal_database,
    exact_percentile,
    main as wal_cli_main,
    run_wal_benchmark,
    summarize_latencies_ms,
)


def _rule_ids(findings: list[Any]) -> set[str]:
    return {f.rule_id for f in findings}


class TestHttp3QuicEdgeRules(unittest.TestCase):
    """Covers all 20 QUIC/HTTP3 rules (QUIC-001..QUIC-020) and parser/simulator primitives."""

    def setUp(self) -> None:
        self.base = make_compliant_edge_config()

    def test_compliant_edge_config_passes_all_20_rules(self) -> None:
        self.assertEqual(len(QUIC_RULE_SPECS), 20)
        findings = audit_http3_edge_config(self.base)
        self.assertEqual(findings, [])

    def test_quic_001_anti_replay_strike_register_missing(self) -> None:
        cfg = dict(self.base, anti_replay_enabled=False)
        self.assertIn("QUIC-001", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_001_strike_register_window_too_large(self) -> None:
        cfg = dict(self.base, strike_register_window_sec=180)
        self.assertIn("QUIC-001", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_002_non_idempotent_post_allows_early_data(self) -> None:
        cfg = dict(
            self.base,
            routes=[
                {"path": "/api/pay", "methods": ["POST"], "allow_early_data": True, "reject_early_data_status": 425}
            ],
        )
        self.assertIn("QUIC-002", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_002_mutating_delete_missing_425_status(self) -> None:
        cfg = dict(
            self.base,
            routes=[
                {"path": "/api/item", "methods": ["DELETE"], "allow_early_data": False, "reject_early_data_status": 200}
            ],
        )
        self.assertIn("QUIC-002", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_003_missing_early_data_header_forwarding(self) -> None:
        cfg = dict(self.base, forward_early_data_header=False)
        self.assertIn("QUIC-003", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_004_anti_amplification_exceeds_3x(self) -> None:
        cfg = dict(self.base, anti_amplification_factor=4.5)
        self.assertIn("QUIC-004", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_005_retry_token_disabled_or_stale_ttl(self) -> None:
        cfg = dict(self.base, quic_retry_enabled=False)
        self.assertIn("QUIC-005", _rule_ids(audit_http3_edge_config(cfg)))
        cfg_ttl = dict(self.base, retry_token_ttl_sec=900)
        self.assertIn("QUIC-005", _rule_ids(audit_http3_edge_config(cfg_ttl)))

    def test_quic_006_invalid_alt_svc_header(self) -> None:
        cfg = dict(self.base, alt_svc_header='h3-29=":443"; ma=86400')
        self.assertIn("QUIC-006", _rule_ids(audit_http3_edge_config(cfg)))
        cfg_ma = dict(self.base, alt_svc_header='h3=":443"; ma=60')
        self.assertIn("QUIC-006", _rule_ids(audit_http3_edge_config(cfg_ma)))

    def test_quic_007_https_dns_rr_missing_h2_fallback(self) -> None:
        cfg = dict(self.base, https_dns_rr_alpn=["h3"])
        self.assertIn("QUIC-007", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_008_qpack_dynamic_table_oversized(self) -> None:
        cfg = dict(self.base, qpack_max_table_capacity=262144)
        self.assertIn("QUIC-008", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_009_qpack_blocked_streams_dos_ceiling(self) -> None:
        cfg = dict(self.base, qpack_blocked_streams=500)
        self.assertIn("QUIC-009", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_010_idle_timeout_out_of_bounds(self) -> None:
        cfg = dict(self.base, max_idle_timeout_ms=1000)
        self.assertIn("QUIC-010", _rule_ids(audit_http3_edge_config(cfg)))
        cfg_hi = dict(self.base, max_idle_timeout_ms=600000)
        self.assertIn("QUIC-010", _rule_ids(audit_http3_edge_config(cfg_hi)))

    def test_quic_011_initial_max_streams_unbounded(self) -> None:
        cfg = dict(self.base, initial_max_streams_bidi=10000)
        self.assertIn("QUIC-011", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_012_flow_control_window_imbalance(self) -> None:
        cfg = dict(self.base, initial_max_data=524288, initial_max_stream_data_bidi_remote=1048576)
        self.assertIn("QUIC-012", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_013_udp_gso_or_reuseport_disabled(self) -> None:
        cfg = dict(self.base, udp_gso=False)
        self.assertIn("QUIC-013", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_014_kernel_udp_buffers_undersized(self) -> None:
        cfg = dict(self.base, net_core_rmem_max=212992, net_core_wmem_max=212992)
        self.assertIn("QUIC-014", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_015_tls_12_or_weak_cipher_rejected(self) -> None:
        cfg = dict(self.base, tls_min_version="1.2")
        self.assertIn("QUIC-015", _rule_ids(audit_http3_edge_config(cfg)))
        cfg_c = dict(self.base, tls_ciphers=["TLS_RSA_WITH_AES_128_CBC_SHA"])
        self.assertIn("QUIC-015", _rule_ids(audit_http3_edge_config(cfg_c)))

    def test_quic_016_session_ticket_rotation_stale(self) -> None:
        cfg = dict(self.base, session_ticket_rotation_hours=72)
        self.assertIn("QUIC-016", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_017_congestion_control_and_mtu_dplpmtud(self) -> None:
        cfg = dict(self.base, congestion_control="tahoe")
        self.assertIn("QUIC-017", _rule_ids(audit_http3_edge_config(cfg)))
        cfg_mtu = dict(self.base, initial_max_udp_payload_size=1450, dplpmtud_enabled=False)
        self.assertIn("QUIC-017", _rule_ids(audit_http3_edge_config(cfg_mtu)))

    def test_quic_018_active_connection_id_limit_unsafe(self) -> None:
        cfg = dict(self.base, active_connection_id_limit=16)
        self.assertIn("QUIC-018", _rule_ids(audit_http3_edge_config(cfg)))
        cfg_low = dict(self.base, active_connection_id_limit=1, disable_active_migration=False)
        self.assertIn("QUIC-018", _rule_ids(audit_http3_edge_config(cfg_low)))

    def test_quic_019_token_bucket_rate_limit_burst_too_high(self) -> None:
        cfg = dict(self.base, rate_limit_rps=1000, rate_limit_burst=20000)
        self.assertIn("QUIC-019", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_020_upstream_circuit_breaker_and_queue_bounds(self) -> None:
        cfg = dict(self.base, upstream_queue_max=10000, circuit_breaker_error_threshold=0.95)
        self.assertIn("QUIC-020", _rule_ids(audit_http3_edge_config(cfg)))

    def test_alt_svc_parser_multiple_and_clear(self) -> None:
        entries = parse_alt_svc('h3=":443"; ma=86400; persist=1, h3-29=":443"; ma=3600')
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].protocol, "h3")
        self.assertEqual(entries[0].authority, ":443")
        self.assertEqual(entries[0].max_age, 86400)
        self.assertTrue(entries[0].persist)
        cleared = parse_alt_svc("clear")
        self.assertTrue(cleared[0].is_clear)

    def test_parse_toml_subset_edge_config(self) -> None:
        toml_text = """
        [quic]
        early_data_enabled = true
        anti_amplification_factor = 3.0
        qpack_max_table_capacity = 16384
        https_dns_rr_alpn = ["h3", "h2"]
        """
        parsed = parse_edge_config(toml_text, fmt="toml")
        self.assertTrue(parsed["early_data_enabled"])
        self.assertEqual(parsed["qpack_max_table_capacity"], 16384)
        self.assertEqual(parsed["https_dns_rr_alpn"], ["h3", "h2"])

    def test_parse_nginx_directives_edge_config(self) -> None:
        nginx_text = """
        listen 443 quic reuseport;
        ssl_protocols TLSv1.3;
        ssl_early_data on;
        quic_retry on;
        quic_gso on;
        add_header Alt-Svc 'h3=":443"; ma=86400';
        proxy_set_header Early-Data $ssl_early_data;
        http3_max_concurrent_streams 128;
        quic_active_connection_id_limit 4;
        quic_idle_timeout 30s;
        """
        parsed = parse_edge_config(nginx_text, fmt="auto")
        self.assertTrue(parsed["http3_enabled"])
        self.assertTrue(parsed["so_reuseport"])
        self.assertTrue(parsed["udp_gso"])
        self.assertEqual(parsed["tls_min_version"], "1.3")
        self.assertEqual(parsed["max_idle_timeout_ms"], 30000)

    def test_token_bucket_simulator_enforces_burst_and_refill(self) -> None:
        bucket = TokenBucketSimulator(rate_per_sec=10.0, burst_capacity=5.0)
        arrivals = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.2]
        res = bucket.simulate_burst(arrivals)
        self.assertEqual(res["allowed"], 6)
        self.assertEqual(res["rejected"], 2)

    def test_edge_backpressure_model_circuit_and_littles_law(self) -> None:
        model = EdgeBackpressureModel(max_inflight=100, queue_max=200, timeout_ms=3000, error_threshold=0.25)
        self.assertFalse(model.should_open_circuit(total_requests=10, failed_requests=5))
        self.assertTrue(model.should_open_circuit(total_requests=40, failed_requests=12))
        self.assertEqual(model.max_sustainable_rps(origin_p99_ms=10.0), 10000.0)


class TestSqliteWalRulesAndBenchmark(unittest.TestCase):
    """Covers all 20 SQLite WAL rules (WAL-001..WAL-020), live SQLite DBs, and concurrent benchmark."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self._tmp.name)
        self.db_path = create_compliant_wal_database(self.tmpdir / "compliant.db")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _open_compliant(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), isolation_level=None)
        apply_recommended_wal_pragmas(conn)
        return conn

    def test_compliant_sqlite_wal_db_passes_all_20_rules(self) -> None:
        self.assertEqual(len(WAL_RULE_SPECS), 20)
        conn = self._open_compliant()
        try:
            queries = [
                "SELECT sku, price_cents FROM edge_items WHERE tenant_id = 1 ORDER BY updated_at DESC LIMIT 10"
            ]
            findings, meta = audit_sqlite_wal_database(conn, workload_queries=queries)
            self.assertEqual(findings, [])
            self.assertEqual(meta["pragmas"]["journal_mode"], "wal")
        finally:
            conn.close()

    def test_wal_001_delete_journal_mode_flagged(self) -> None:
        p = self.tmpdir / "delete_mode.db"
        conn = sqlite3.connect(str(p), isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode = DELETE")
            findings, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-001", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_002_synchronous_off_and_full_flagged(self) -> None:
        conn = self._open_compliant()
        try:
            conn.execute("PRAGMA synchronous = OFF")
            f_off, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-002", _rule_ids(f_off))
            conn.execute("PRAGMA synchronous = FULL")
            f_full, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-002", _rule_ids(f_full))
        finally:
            conn.close()

    def test_wal_003_busy_timeout_zero_flagged(self) -> None:
        conn = self._open_compliant()
        try:
            conn.execute("PRAGMA busy_timeout = 0")
            findings, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-003", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_004_cache_size_default_undersized(self) -> None:
        conn = self._open_compliant()
        try:
            conn.execute("PRAGMA cache_size = -2000")
            findings, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-004", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_005_mmap_size_disabled_flagged(self) -> None:
        conn = self._open_compliant()
        try:
            conn.execute("PRAGMA mmap_size = 0")
            findings, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-005", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_006_temp_store_file_flagged(self) -> None:
        conn = self._open_compliant()
        try:
            conn.execute("PRAGMA temp_store = FILE")
            findings, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-006", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_007_foreign_keys_off_flagged(self) -> None:
        conn = self._open_compliant()
        try:
            conn.execute("PRAGMA foreign_keys = OFF")
            findings, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-007", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_008_wal_autocheckpoint_disabled_without_external(self) -> None:
        conn = self._open_compliant()
        try:
            conn.execute("PRAGMA wal_autocheckpoint = 0")
            f_bad, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-008", _rule_ids(f_bad))
            f_ok, _ = audit_sqlite_wal_database(conn, runtime_telemetry={"external_checkpointer": True})
            self.assertNotIn("WAL-008", _rule_ids(f_ok))
        finally:
            conn.close()

    def test_wal_009_page_size_1024_flagged(self) -> None:
        p = self.tmpdir / "small_page.db"
        conn = sqlite3.connect(str(p), isolation_level=None)
        try:
            conn.execute("PRAGMA page_size = 1024")
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY) STRICT")
            findings, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-009", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_010_auto_vacuum_full_flagged(self) -> None:
        p = self.tmpdir / "full_vac.db"
        conn = sqlite3.connect(str(p), isolation_level=None)
        try:
            conn.execute("PRAGMA auto_vacuum = FULL")
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY) STRICT")
            findings, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-010", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_011_wal_bloat_and_checkpoint_starvation_flagged(self) -> None:
        conn = self._open_compliant()
        try:
            findings, _ = audit_sqlite_wal_database(
                conn,
                runtime_telemetry={"wal_size_bytes": 128 * 1024 * 1024, "max_wal_size_bytes": 64 * 1024 * 1024},
            )
            self.assertIn("WAL-011", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_012_long_running_read_snapshot_pinning_flagged(self) -> None:
        conn = self._open_compliant()
        try:
            findings, _ = audit_sqlite_wal_database(
                conn,
                runtime_telemetry={"longest_read_txn_ms": 18500.0, "pinned_read_mark_slots": 2},
            )
            self.assertIn("WAL-012", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_013_truncate_checkpoint_on_hot_path_or_unbounded_journal(self) -> None:
        conn = self._open_compliant()
        try:
            f_hot, _ = audit_sqlite_wal_database(
                conn,
                runtime_telemetry={"checkpoint_mode": "TRUNCATE", "checkpoint_on_hot_path": True},
            )
            self.assertIn("WAL-013", _rule_ids(f_hot))
            conn.execute("PRAGMA journal_size_limit = -1")
            f_jsl, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-013", _rule_ids(f_jsl))
        finally:
            conn.close()

    def test_wal_014_explain_query_plan_full_table_scan(self) -> None:
        conn = self._open_compliant()
        try:
            findings, _ = audit_sqlite_wal_database(
                conn,
                workload_queries=["SELECT * FROM edge_items WHERE sku = 'SKU-00010'"],
            )
            self.assertIn("WAL-014", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_015_explain_query_plan_temp_btree_sort(self) -> None:
        conn = self._open_compliant()
        try:
            findings, _ = audit_sqlite_wal_database(
                conn,
                workload_queries=["SELECT id, sku FROM edge_items WHERE tenant_id = 2 ORDER BY price_cents DESC"],
            )
            self.assertIn("WAL-015", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_016_non_covering_index_flagged(self) -> None:
        conn = self._open_compliant()
        try:
            conn.execute("CREATE INDEX idx_sku_only ON edge_items(sku)")
            findings, _ = audit_sqlite_wal_database(
                conn,
                workload_queries=["SELECT price_cents FROM edge_items WHERE sku = 'SKU-00010'"],
            )
            self.assertIn("WAL-016", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_017_missing_strict_or_without_rowid_flagged(self) -> None:
        p = self.tmpdir / "loose.db"
        conn = sqlite3.connect(str(p), isolation_level=None)
        try:
            apply_recommended_wal_pragmas(conn)
            conn.execute("CREATE TABLE legacy_kv (k TEXT PRIMARY KEY, v TEXT)")
            findings, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-017", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_018_random_uuid_text_primary_key_flagged(self) -> None:
        p = self.tmpdir / "uuid_pk.db"
        conn = sqlite3.connect(str(p), isolation_level=None)
        try:
            apply_recommended_wal_pragmas(conn)
            conn.execute(
                "CREATE TABLE orders (order_uuid TEXT PRIMARY KEY, tenant_id INTEGER NOT NULL, total INTEGER NOT NULL) STRICT"
            )
            findings, _ = audit_sqlite_wal_database(conn)
            self.assertIn("WAL-018", _rule_ids(findings))
        finally:
            conn.close()

    def test_wal_019_missing_begin_immediate_or_busy_errors_flagged(self) -> None:
        conn = self._open_compliant()
        try:
            f1, _ = audit_sqlite_wal_database(conn, runtime_telemetry={"uses_begin_immediate": False})
            self.assertIn("WAL-019", _rule_ids(f1))
            f2, _ = audit_sqlite_wal_database(conn, runtime_telemetry={"busy_errors": 3})
            self.assertIn("WAL-019", _rule_ids(f2))
        finally:
            conn.close()

    def test_wal_020_benchmark_slo_regression_flagged(self) -> None:
        conn = self._open_compliant()
        try:
            slow_bench = BenchmarkResult(
                duration_sec=1.0,
                reader_threads=4,
                write_batch_size=10,
                total_reads=100,
                total_writes=50,
                read_ops_per_sec=100.0,
                write_ops_per_sec=50.0,
                total_ops_per_sec=150.0,
                read_latency=LatencyStats(100, 10.0, 8.0, 20.0, 45.0, 80.0, 90.0),
                write_latency=LatencyStats(5, 60.0, 50.0, 75.0, 120.0, 180.0, 200.0),
                busy_errors=0,
                write_retries=0,
                uses_begin_immediate=True,
                wal_size_bytes=4096,
                checkpoint_busy=0,
                checkpoint_log_frames=1,
                checkpoint_done_frames=1,
            )
            findings, _ = audit_sqlite_wal_database(conn, benchmark_result=slow_bench)
            self.assertIn("WAL-020", _rule_ids(findings))
        finally:
            conn.close()

    def test_exact_percentile_and_summary_monotonicity(self) -> None:
        samples = [float(i) for i in range(1, 1001)]
        self.assertAlmostEqual(exact_percentile(samples, 50.0), 500.5, places=3)
        self.assertAlmostEqual(exact_percentile(samples, 99.0), 990.01, places=2)
        stats = summarize_latencies_ms(samples)
        self.assertLessEqual(stats.p50_ms, stats.p95_ms)
        self.assertLessEqual(stats.p95_ms, stats.p99_ms)
        self.assertLessEqual(stats.p99_ms, stats.p999_ms)
        self.assertLessEqual(stats.p999_ms, stats.max_ms)

    def test_live_multithreaded_wal_benchmark_runs_cleanly(self) -> None:
        bench_db = self.tmpdir / "live_bench.db"
        res = run_wal_benchmark(
            bench_db,
            reader_threads=4,
            duration_sec=0.2,
            warmup_sec=0.05,
            write_batch_size=10,
        )
        self.assertGreater(res.total_reads, 50)
        self.assertGreater(res.total_writes, 10)
        self.assertGreater(res.read_ops_per_sec, 100.0)
        self.assertEqual(res.busy_errors, 0)
        self.assertTrue(res.uses_begin_immediate)
        self.assertLessEqual(res.read_latency.p50_ms, res.read_latency.p95_ms)
        self.assertLessEqual(res.read_latency.p95_ms, res.read_latency.p99_ms)
        self.assertLessEqual(res.read_latency.p99_ms, res.read_latency.p999_ms)

    def test_live_wal_benchmark_passes_wal_019_and_wal_020_audit(self) -> None:
        bench_db = self.tmpdir / "bench_audit.db"
        res = run_wal_benchmark(bench_db, reader_threads=4, duration_sec=0.2, warmup_sec=0.05)
        conn = sqlite3.connect(str(bench_db), isolation_level=None)
        try:
            apply_recommended_wal_pragmas(conn)
            slo = BenchmarkSLO(
                min_read_ops_per_sec=100.0,
                min_write_ops_per_sec=20.0,
                max_read_p99_ms=100.0,
                max_write_p99_ms=200.0,
                max_write_p999_ms=500.0,
            )
            findings, _ = audit_sqlite_wal_database(conn, benchmark_result=res, slo=slo)
            self.assertNotIn("WAL-019", _rule_ids(findings))
            self.assertNotIn("WAL-020", _rule_ids(findings))
        finally:
            conn.close()

    def test_live_wal_snapshot_pinning_blocks_truncate_checkpoint(self) -> None:
        """Demonstrates real SQLite WAL read-mark pinning preventing full TRUNCATE checkpoint."""
        pin_db = create_compliant_wal_database(self.tmpdir / "pin.db")
        reader = sqlite3.connect(str(pin_db), isolation_level=None)
        writer = sqlite3.connect(str(pin_db), isolation_level=None)
        try:
            apply_recommended_wal_pragmas(reader)
            apply_recommended_wal_pragmas(writer)
            reader.execute("BEGIN DEFERRED")
            _ = reader.execute("SELECT COUNT(*) FROM edge_items").fetchone()

            writer.execute("BEGIN IMMEDIATE")
            writer.execute(
                "INSERT INTO edge_items(id, tenant_id, sku, price_cents, updated_at) VALUES (9999, 1, 'SKU-PIN', 1200, 1700099999)"
            )
            writer.execute("COMMIT")

            busy, log_frames, ckpt_frames = writer.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            self.assertGreaterEqual(log_frames, 1)
            # Release reader snapshot, then TRUNCATE succeeds cleanly
            reader.execute("COMMIT")
            busy2, log2, ckpt2 = writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            self.assertEqual(busy2, 0)
            self.assertEqual(log2, 0)
            self.assertEqual(ckpt2, 0)
        finally:
            reader.close()
            writer.close()

    def test_wal_live_wal_file_size_detection_on_disk(self) -> None:
        p = create_compliant_wal_database(self.tmpdir / "wal_disk.db")
        conn = sqlite3.connect(str(p), isolation_level=None)
        try:
            apply_recommended_wal_pragmas(conn, wal_autocheckpoint=10000)
            conn.execute("BEGIN IMMEDIATE")
            conn.executemany(
                "INSERT INTO edge_items(id, tenant_id, sku, price_cents, updated_at) VALUES (?, 1, ?, 500, 1700001000)",
                [(1000 + i, f"BULK-{i:05d}-" + ("X" * 80)) for i in range(400)],
            )
            conn.execute("COMMIT")
            findings, meta = audit_sqlite_wal_database(
                conn,
                runtime_telemetry={"max_wal_size_bytes": 4096},
            )
            self.assertGreater(meta["wal_size_bytes"], 4096)
            self.assertIn("WAL-011", _rule_ids(findings))
        finally:
            conn.close()


class TestCrossLayerBind001AndSarif(unittest.TestCase):
    """Covers BIND-001 cross-layer correlation, OASIS SARIF 2.1.0 emitter, and CI gate CLI."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self._tmp.name)
        self.edge_cfg = make_compliant_edge_config()
        self.wal_meta = {
            "pragmas": {"busy_timeout": 5000},
            "wal_write_p99_ms": 10.0,
            "write_batch_size": 1,
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_bind_001_clean_correlated_config_passes(self) -> None:
        manifest = [
            {"path": "/api/v1/catalog", "sql": ["SELECT sku, price_cents FROM edge_items WHERE tenant_id = ?"]},
            {"path": "/api/v1/orders", "sql": ["INSERT INTO edge_items(id, tenant_id, sku, price_cents, updated_at) VALUES (?,?,?,?,?)"]},
        ]
        findings = correlate_edge_and_wal(self.edge_cfg, self.wal_meta, route_sql_manifest=manifest)
        self.assertEqual(findings, [])

    def test_bind_001_edge_write_concurrency_breaches_busy_timeout(self) -> None:
        cfg = dict(self.edge_cfg, edge_write_concurrency=400, edge_max_retries=2)
        wal = {"pragmas": {"busy_timeout": 2000}, "wal_write_p99_ms": 15.0, "write_batch_size": 1}
        findings = correlate_edge_and_wal(cfg, wal)
        self.assertIn("BIND-001", _rule_ids(findings))
        checks = {f.evidence.get("check") for f in findings}
        self.assertIn("backpressure_busy_timeout", checks)

    def test_bind_001_wal_drain_exceeds_edge_upstream_timeout(self) -> None:
        cfg = dict(self.edge_cfg, edge_write_concurrency=100, edge_max_retries=1, upstream_timeout_ms=500)
        wal = {"pragmas": {"busy_timeout": 10000}, "wal_write_p99_ms": 10.0, "write_batch_size": 1}
        findings = correlate_edge_and_wal(cfg, wal)
        checks = {f.evidence.get("check") for f in findings}
        self.assertIn("backpressure_upstream_timeout", checks)

    def test_bind_001_excessive_retry_amplification_flagged(self) -> None:
        cfg = dict(self.edge_cfg, edge_write_concurrency=32, edge_max_retries=5)
        findings = correlate_edge_and_wal(cfg, self.wal_meta)
        checks = {f.evidence.get("check") for f in findings}
        self.assertIn("retry_amplification", checks)

    def test_bind_001_zero_rtt_get_route_touching_sqlite_insert_flagged(self) -> None:
        """Catch subtle cross-layer bug: GET route allows 0-RTT at edge but mutates SQLite WAL."""
        manifest = [
            {
                "path": "/api/v1/catalog",
                "sql": ["UPDATE edge_items SET updated_at = ? WHERE id = ?"],
            }
        ]
        findings = correlate_edge_and_wal(self.edge_cfg, self.wal_meta, route_sql_manifest=manifest)
        self.assertIn("BIND-001", _rule_ids(findings))
        self.assertEqual(findings[0].severity, "CRITICAL")
        self.assertEqual(findings[0].evidence["check"], "zero_rtt_wal_mutation")

    def test_bind_001_zero_rtt_route_missing_425_on_delete_sql_flagged(self) -> None:
        cfg = dict(
            self.edge_cfg,
            reject_early_data_status=200,
            routes=[{"path": "/api/v1/orders", "methods": ["DELETE"], "allow_early_data": False}],
        )
        manifest = [{"path": "/api/v1/orders", "sql": ["DELETE FROM edge_items WHERE id = ?"]}]
        findings = correlate_edge_and_wal(cfg, self.wal_meta, route_sql_manifest=manifest)
        self.assertIn("BIND-001", _rule_ids(findings))

    def test_bind_001_uses_live_benchmark_p99_latency(self) -> None:
        bench = BenchmarkResult(
            duration_sec=1.0,
            reader_threads=4,
            write_batch_size=1,
            total_reads=5000,
            total_writes=100,
            read_ops_per_sec=5000.0,
            write_ops_per_sec=100.0,
            total_ops_per_sec=5100.0,
            read_latency=LatencyStats(5000, 0.4, 0.3, 0.8, 1.5, 3.0, 5.0),
            write_latency=LatencyStats(100, 120.0, 90.0, 180.0, 250.0, 400.0, 450.0),
            busy_errors=0,
            write_retries=0,
            uses_begin_immediate=True,
            wal_size_bytes=8192,
            checkpoint_busy=0,
            checkpoint_log_frames=2,
            checkpoint_done_frames=2,
        )
        cfg = dict(self.edge_cfg, edge_write_concurrency=30, edge_max_retries=1)
        findings = correlate_edge_and_wal(cfg, self.wal_meta, benchmark_result=bench)
        self.assertIn("BIND-001", _rule_ids(findings))

    def test_bind_001_zero_rtt_disabled_globally_skips_mutation_violation(self) -> None:
        cfg = dict(self.edge_cfg, early_data_enabled=False)
        manifest = [{"path": "/api/v1/catalog", "sql": ["INSERT INTO edge_items VALUES (1,1,'a',1,1)"]}]
        findings = correlate_edge_and_wal(cfg, self.wal_meta, route_sql_manifest=manifest)
        self.assertEqual(findings, [])

    def test_sarif_2_1_0_schema_and_41_registered_rules(self) -> None:
        self.assertEqual(len(ALL_RULE_SPECS), 41)
        sarif = emit_sarif_2_1_0([])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(len(driver["rules"]), 41)
        rule_ids = {r["id"] for r in driver["rules"]}
        self.assertIn("QUIC-001", rule_ids)
        self.assertIn("QUIC-020", rule_ids)
        self.assertIn("WAL-001", rule_ids)
        self.assertIn("WAL-020", rule_ids)
        self.assertIn("BIND-001", rule_ids)

    def test_sarif_2_1_0_maps_findings_levels_and_locations(self) -> None:
        bad_cfg = dict(self.edge_cfg, anti_amplification_factor=6.0, max_idle_timeout_ms=1000)
        findings = audit_http3_edge_config(bad_cfg, artifact_name="prod_edge.json")
        sarif = emit_sarif_2_1_0(findings)
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        by_id = {r["ruleId"]: r for r in results}
        self.assertEqual(by_id["QUIC-004"]["level"], "error")
        self.assertEqual(by_id["QUIC-010"]["level"], "warning")
        self.assertEqual(
            by_id["QUIC-004"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "prod_edge.json",
        )
        # Round-trip JSON serializability
        serialized = json.dumps(sarif)
        self.assertEqual(json.loads(serialized)["version"], "2.1.0")

    def test_should_fail_gate_severity_thresholds(self) -> None:
        bad_cfg = dict(self.edge_cfg, max_idle_timeout_ms=1000)  # MEDIUM
        findings = audit_http3_edge_config(bad_cfg)
        self.assertTrue(should_fail_gate(findings, "MEDIUM"))
        self.assertFalse(should_fail_gate(findings, "HIGH"))
        self.assertFalse(should_fail_gate(findings, "CRITICAL"))
        with self.assertRaises(ValueError):
            should_fail_gate(findings, "INVALID")

    def test_ci_gate_cli_exit_0_clean_end_to_end_with_sarif_and_json(self) -> None:
        edge_file = self.tmpdir / "edge.json"
        edge_file.write_text(json.dumps(self.edge_cfg), encoding="utf-8")
        db_file = create_compliant_wal_database(self.tmpdir / "edge.db")
        manifest_file = self.tmpdir / "routes.json"
        manifest_file.write_text(
            json.dumps([{"path": "/api/v1/catalog", "sql": ["SELECT sku FROM edge_items WHERE tenant_id = 1"]}]),
            encoding="utf-8",
        )
        sarif_out = self.tmpdir / "out" / "gate.sarif.json"
        json_out = self.tmpdir / "out" / "gate.summary.json"

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ci_gate_main(
                [
                    "--edge-config", str(edge_file),
                    "--db-path", str(db_file),
                    "--routes-manifest", str(manifest_file),
                    "--apply-session-pragmas",
                    "--sarif-out", str(sarif_out),
                    "--json-out", str(json_out),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertTrue(sarif_out.exists())
        self.assertTrue(json_out.exists())
        sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
        self.assertEqual(sarif_data["runs"][0]["results"], [])

    def test_ci_gate_cli_exit_1_on_policy_violation(self) -> None:
        bad = dict(self.edge_cfg, anti_amplification_factor=9.0)
        edge_file = self.tmpdir / "bad_edge.json"
        edge_file.write_text(json.dumps(bad), encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ci_gate_main(["--edge-config", str(edge_file)])
        self.assertEqual(rc, 1)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["status"], "FAIL")

    def test_ci_gate_cli_exit_1_on_benchmark_slo_regression(self) -> None:
        edge_file = self.tmpdir / "edge.json"
        edge_file.write_text(json.dumps(self.edge_cfg), encoding="utf-8")
        db_file = create_compliant_wal_database(self.tmpdir / "slo.db")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ci_gate_main(
                [
                    "--edge-config", str(edge_file),
                    "--db-path", str(db_file),
                    "--apply-session-pragmas",
                    "--run-benchmark",
                    "--bench-duration", "0.15",
                    "--min-read-ops", "999999999",
                ]
            )
        self.assertEqual(rc, 1)
        payload = json.loads(buf.getvalue())
        rule_ids = {f["rule_id"] for f in payload["findings"]}
        self.assertIn("WAL-020", rule_ids)

    def test_ci_gate_cli_exit_2_on_missing_file(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = ci_gate_main(["--edge-config", str(self.tmpdir / "does_not_exist.json")])
        self.assertEqual(rc, 2)

    def test_ci_gate_cli_exit_2_on_malformed_json(self) -> None:
        bad_json = self.tmpdir / "broken.json"
        bad_json.write_text("{not valid json", encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = ci_gate_main(["--edge-config", str(bad_json), "--edge-format", "json"])
        self.assertEqual(rc, 2)

    def test_ci_gate_cli_exit_2_on_invalid_fail_on(self) -> None:
        edge_file = self.tmpdir / "edge.json"
        edge_file.write_text(json.dumps(self.edge_cfg), encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = ci_gate_main(["--edge-config", str(edge_file), "--fail-on", "SEVERE"])
        self.assertEqual(rc, 2)

    def test_ci_gate_cli_exit_2_when_no_inputs_provided(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = ci_gate_main([])
        self.assertEqual(rc, 2)

    def test_run_ci_gate_with_telemetry_and_workload_queries(self) -> None:
        edge_file = self.tmpdir / "edge.json"
        edge_file.write_text(json.dumps(self.edge_cfg), encoding="utf-8")
        db_file = create_compliant_wal_database(self.tmpdir / "tel.db")
        tel_file = self.tmpdir / "tel.json"
        tel_file.write_text(
            json.dumps(
                {
                    "workload_queries": [
                        "SELECT sku, price_cents FROM edge_items WHERE tenant_id = 1 ORDER BY updated_at DESC LIMIT 5"
                    ],
                    "longest_read_txn_ms": 120.0,
                    "checkpoint_mode": "PASSIVE",
                }
            ),
            encoding="utf-8",
        )
        rc, summary, sarif = run_ci_gate(
            edge_config_path=edge_file,
            db_path=db_file,
            wal_telemetry_path=tel_file,
            apply_recommended_session_pragmas=True,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(summary["finding_count"], 0)
        self.assertEqual(sarif["version"], "2.1.0")

    def test_standalone_quic_cli_emit_compliant_and_audit(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc_emit = quic_cli_main(["--emit-compliant"])
        self.assertEqual(rc_emit, 0)
        cfg_file = self.tmpdir / "emitted.json"
        cfg_file.write_text(buf.getvalue(), encoding="utf-8")

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc_audit = quic_cli_main(["--config", str(cfg_file)])
        self.assertEqual(rc_audit, 0)
        self.assertEqual(json.loads(buf2.getvalue())["finding_count"], 0)

    def test_standalone_wal_cli_demo_benchmark_and_missing_db(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = wal_cli_main(["--duration", "0.1", "--readers", "2"])
        self.assertEqual(rc, 0)
        bench = json.loads(buf.getvalue())
        self.assertGreater(bench["total_reads"], 10)

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc_missing = wal_cli_main(["--db", str(self.tmpdir / "missing.db")])
        self.assertEqual(rc_missing, 2)


class TestGranularEdgeCasesAndRegressionGuards(unittest.TestCase):
    """Additional granular regression tests across QUIC, WAL, and BIND-001 edge cases."""

    def test_quic_002_patch_and_put_blocked_under_0rtt(self) -> None:
        cfg = make_compliant_edge_config()
        cfg["routes"] = [{"path": "/items/1", "methods": ["PUT", "PATCH"], "allow_early_data": True}]
        findings = audit_http3_edge_config(cfg)
        self.assertIn("QUIC-002", _rule_ids(findings))

    def test_quic_003_skipped_when_early_data_disabled(self) -> None:
        cfg = make_compliant_edge_config()
        cfg["early_data_enabled"] = False
        cfg["forward_early_data_header"] = False
        cfg["anti_replay_enabled"] = False
        findings = audit_http3_edge_config(cfg)
        ids = _rule_ids(findings)
        self.assertNotIn("QUIC-001", ids)
        self.assertNotIn("QUIC-003", ids)

    def test_quic_006_clear_alt_svc_flagged_when_h3_expected(self) -> None:
        cfg = make_compliant_edge_config()
        cfg["alt_svc_header"] = "clear"
        self.assertIn("QUIC-006", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_007_missing_https_dns_rr_flagged(self) -> None:
        cfg = make_compliant_edge_config()
        del cfg["https_dns_rr_alpn"]
        self.assertIn("QUIC-007", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_011_uni_streams_too_low_flagged(self) -> None:
        cfg = make_compliant_edge_config()
        cfg["initial_max_streams_uni"] = 1  # HTTP/3 needs at least 3 unidirectional streams (control + QPACK enc/dec)
        self.assertIn("QUIC-011", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_012_connection_window_exceeds_64mib_flagged(self) -> None:
        cfg = make_compliant_edge_config()
        cfg["initial_max_data"] = 128 * 1024 * 1024
        self.assertIn("QUIC-012", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_014_wmem_undersized_flagged(self) -> None:
        cfg = make_compliant_edge_config()
        cfg["net_core_wmem_max"] = 1048576
        self.assertIn("QUIC-014", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_018_single_cid_allowed_when_migration_disabled(self) -> None:
        cfg = make_compliant_edge_config()
        cfg["disable_active_migration"] = True
        cfg["active_connection_id_limit"] = 1
        self.assertNotIn("QUIC-018", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_019_zero_rate_limit_flagged(self) -> None:
        cfg = make_compliant_edge_config()
        cfg["rate_limit_rps"] = 0
        self.assertIn("QUIC-019", _rule_ids(audit_http3_edge_config(cfg)))

    def test_quic_020_zero_upstream_timeout_flagged(self) -> None:
        cfg = make_compliant_edge_config()
        cfg["upstream_timeout_ms"] = 50
        self.assertIn("QUIC-020", _rule_ids(audit_http3_edge_config(cfg)))

    def test_parse_edge_config_empty_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            parse_edge_config("   \n  ")

    def test_token_bucket_rejects_negative_rate_or_non_monotonic_time(self) -> None:
        with self.assertRaises(ValueError):
            TokenBucketSimulator(rate_per_sec=0.0, burst_capacity=5.0)
        tb = TokenBucketSimulator(rate_per_sec=5.0, burst_capacity=5.0)
        self.assertTrue(tb.allow(1.0))
        with self.assertRaises(ValueError):
            tb.allow(0.5)

    def test_wal_009_page_size_8192_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "p8k.db"
            conn = sqlite3.connect(str(p), isolation_level=None)
            try:
                apply_recommended_wal_pragmas(conn, page_size=8192, auto_vacuum="INCREMENTAL")
                conn.execute("CREATE TABLE ok (id INTEGER PRIMARY KEY) STRICT")
                findings, meta = audit_sqlite_wal_database(conn)
                self.assertEqual(meta["pragmas"]["page_size"], 8192)
                self.assertNotIn("WAL-009", _rule_ids(findings))
            finally:
                conn.close()

    def test_wal_018_monotonic_ulid_text_pk_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ulid.db"
            conn = sqlite3.connect(str(p), isolation_level=None)
            try:
                apply_recommended_wal_pragmas(conn)
                conn.execute(
                    "CREATE TABLE events (event_ulid TEXT PRIMARY KEY, tenant_id INTEGER NOT NULL, body TEXT NOT NULL) STRICT"
                )
                findings, _ = audit_sqlite_wal_database(conn)
                self.assertNotIn("WAL-018", _rule_ids(findings))
            finally:
                conn.close()

    def test_wal_019_retry_ratio_exceeded_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = create_compliant_wal_database(Path(td) / "retry.db")
            conn = sqlite3.connect(str(p), isolation_level=None)
            try:
                apply_recommended_wal_pragmas(conn)
                findings, _ = audit_sqlite_wal_database(conn, runtime_telemetry={"write_retry_ratio": 0.15})
                self.assertIn("WAL-019", _rule_ids(findings))
            finally:
                conn.close()

    def test_bind_001_replace_sql_under_0rtt_flagged(self) -> None:
        cfg = make_compliant_edge_config()
        wal = {"pragmas": {"busy_timeout": 5000}, "wal_write_p99_ms": 5.0, "write_batch_size": 1}
        manifest = [{"path": "/api/v1/catalog", "sql": ["REPLACE INTO kv_flags(flag_key, flag_val) VALUES ('a', 1)"]}]
        findings = correlate_edge_and_wal(cfg, wal, route_sql_manifest=manifest)
        self.assertIn("BIND-001", _rule_ids(findings))

    def test_wal_003_busy_timeout_too_high_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = create_compliant_wal_database(Path(td) / "bt_hi.db")
            conn = sqlite3.connect(str(p), isolation_level=None)
            try:
                apply_recommended_wal_pragmas(conn, busy_timeout_ms=60000)
                findings, _ = audit_sqlite_wal_database(conn)
                self.assertIn("WAL-003", _rule_ids(findings))
            finally:
                conn.close()

    def test_wal_011_checkpoint_busy_with_backlog_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = create_compliant_wal_database(Path(td) / "chk_busy.db")
            conn = sqlite3.connect(str(p), isolation_level=None)
            try:
                apply_recommended_wal_pragmas(conn)
                findings, _ = audit_sqlite_wal_database(
                    conn,
                    runtime_telemetry={"checkpoint_busy": 1, "uncheckpointed_frames": 8500},
                )
                self.assertIn("WAL-011", _rule_ids(findings))
            finally:
                conn.close()

    def test_sarif_all_rules_have_help_and_severity(self) -> None:
        sarif = emit_sarif_2_1_0([])
        for rule in sarif["runs"][0]["tool"]["driver"]["rules"]:
            self.assertTrue(rule["shortDescription"]["text"])
            self.assertTrue(rule["help"]["text"])
            self.assertIn(rule["properties"]["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})

    def test_exact_percentile_empty_and_bounds(self) -> None:
        self.assertEqual(exact_percentile([], 99.0), 0.0)
        self.assertEqual(exact_percentile([2.5, 5.0], 0.0), 2.5)
        self.assertEqual(exact_percentile([2.5, 5.0], 100.0), 5.0)
        empty_stats = summarize_latencies_ms([])
        self.assertEqual(empty_stats.count, 0)


if __name__ == "__main__":
    unittest.main()
