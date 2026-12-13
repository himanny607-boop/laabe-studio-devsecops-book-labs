#!/usr/bin/env python3
"""
Book252 Comprehensive Unit Test Suite (>= 210 independent stdlib tests).
Zero external dependencies, zero hardcoded secrets, PYC=0 compliant.
"""
from __future__ import annotations

import copy
import datetime as _dt
import io
import json
import os
import secrets
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from wrangler_edge_config_auditor import (
    RULES,
    audit_wrangler_config,
    export_sarif_210,
    main as auditor_main,
    summarize_findings,
)
from d1_sharding_consistency_engine import (
    D1SessionBookmarkManager,
    D1Shard,
    D1ShardRouter,
    WriteBatchCoalescer,
    audit_d1_sql,
    validate_d1_migration,
)
from r2_presigned_cost_governor import (
    ALLOWED_UPLOAD_MIMES,
    EdgeUsageMetrics,
    build_edge_cache_headers,
    estimate_cloudflare_monthly_cost,
    generate_r2_presigned_url,
    validate_object_key,
    verify_r2_presigned_url,
)


def _baseline_secure_wrangler() -> dict:
    return {
        "name": "edge-saas-api",
        "compatibility_date": "2026-11-15",
        "compatibility_flags": ["nodejs_compat"],
        "placement": {"mode": "smart"},
        "limits": {"cpu_ms": 50},
        "vars": {"APP_ENV": "base", "LOG_FORMAT": "json"},
        "env": {
            "production": {
                "workers_dev": False,
                "vars": {"APP_ENV": "production", "PUBLIC_REGION": "global"},
                "observability": {"enabled": True, "head_sampling_rate": 0.25},
                "d1_databases": [
                    {
                        "binding": "DB_MAIN",
                        "database_name": "saas-core-prod",
                        "database_id": "123e4567-e89b-12d3-a456-426614174000",
                        "migrations_dir": "migrations",
                    }
                ],
                "r2_buckets": [
                    {
                        "binding": "ASSETS_R2",
                        "bucket_name": "saas-tenant-vault-prod",
                        "public_access": False,
                    }
                ],
                "ratelimits": [
                    {"type": "ratelimit", "name": "API_RL", "simple": {"limit": 300, "period": 60}}
                ],
                "queues": {
                    "consumers": [
                        {
                            "queue": "billing-events",
                            "dead_letter_queue": "billing-events-dlq",
                            "max_retries": 4,
                            "max_batch_size": 25,
                            "max_batch_timeout": 10,
                        }
                    ]
                },
                "triggers": {"crons": ["*/15 * * * *", "0 3 * * *"]},
                "cors": {
                    "allow_origins": ["https://app.example.com"],
                    "allow_credentials": True,
                },
                "security_headers": {
                    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
                    "Content-Security-Policy": "default-src 'self'",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "strict-origin-when-cross-origin",
                },
                "kv_namespaces": [
                    {"binding": "FEATURE_FLAGS", "id": "abcdef1234567890", "purpose": "read_heavy_cache"}
                ],
            }
        },
    }


def _ephemeral_cred(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(12)}"


class TestWranglerAuditor(unittest.TestCase):
    def test_001_baseline_clean_zero_findings(self) -> None:
        findings = audit_wrangler_config(_baseline_secure_wrangler())
        self.assertEqual(findings, [])
        summary = summarize_findings(findings)
        self.assertEqual(summary["security_score"], 100)
        self.assertTrue(summary["gate_passed"])

    def test_002_rules_catalog_has_18_unique_rules(self) -> None:
        self.assertEqual(len(RULES), 18)
        self.assertEqual(len({r.rule_id for r in RULES}), 18)

    def test_003_non_dict_raises(self) -> None:
        with self.assertRaises(TypeError):
            audit_wrangler_config(["not", "a", "dict"])  # type: ignore[arg-type]

    def test_004_cfw001_missing_compat_date(self) -> None:
        cfg = _baseline_secure_wrangler()
        del cfg["compatibility_date"]
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW001", ids)

    def test_005_cfw001_stale_compat_date(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["compatibility_date"] = "2023-06-01"
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW001", ids)

    def test_006_cfw001_invalid_calendar_date(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["compatibility_date"] = "2026-02-31"
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW001", ids)

    def test_007_cfw002_secret_in_root_vars(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["vars"]["STRIPE_API_KEY"] = _ephemeral_cred("testval")
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW002", ids)

    def test_008_cfw002_secret_in_prod_vars(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["vars"]["JWT_SIGNING_KEY"] = _ephemeral_cred("testval")
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW002", ids)

    def test_009_cfw002_credential_prefix_value(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["vars"]["MISC_CONFIG"] = "sk_" + secrets.token_hex(8)
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW002", ids)

    def test_010_cfw003_missing_smart_placement(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["placement"] = {"mode": "off"}
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW003", ids)

    def test_011_cfw004_missing_cpu_limits(self) -> None:
        cfg = _baseline_secure_wrangler()
        del cfg["limits"]
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW004", ids)

    def test_012_cfw004_excessive_cpu_limits(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["limits"]["cpu_ms"] = 60000
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW004", ids)

    def test_013_cfw004_bool_cpu_limit_rejected(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["limits"]["cpu_ms"] = True
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW004", ids)

    def test_014_cfw005_workers_dev_true(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["workers_dev"] = True
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW005", ids)

    def test_015_cfw006_observability_disabled(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["observability"] = {"enabled": False}
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW006", ids)

    def test_016_cfw006_invalid_sampling_rate(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["observability"]["head_sampling_rate"] = 1.5
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW006", ids)

    def test_017_cfw007_bad_d1_uuid(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["d1_databases"][0]["database_id"] = "not-a-uuid"
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW007", ids)

    def test_018_cfw007_dev_d1_name_in_prod(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["d1_databases"][0]["database_name"] = "saas-staging-db"
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW007", ids)

    def test_019_cfw008_r2_public_access(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["r2_buckets"][0]["public_access"] = True
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW008", ids)

    def test_020_cfw008_r2_dev_domain(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["r2_buckets"][0]["public_domain"] = "https://pub-123.r2.dev"
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW008", ids)

    def test_021_cfw009_missing_ratelimit(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["ratelimits"] = []
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW009", ids)

    def test_022_cfw009_overly_permissive_ratelimit(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["ratelimits"][0]["simple"]["limit"] = 25000
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW009", ids)

    def test_023_cfw010_unsafe_compat_flag(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["compatibility_flags"].append("unsafe_eval")
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW010", ids)

    def test_024_cfw011_missing_dlq(self) -> None:
        cfg = _baseline_secure_wrangler()
        del cfg["env"]["production"]["queues"]["consumers"][0]["dead_letter_queue"]
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW011", ids)

    def test_025_cfw011_bad_max_retries(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["queues"]["consumers"][0]["max_retries"] = 50
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW011", ids)

    def test_026_cfw012_batch_size_too_large(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["queues"]["consumers"][0]["max_batch_size"] = 250
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW012", ids)

    def test_027_cfw012_batch_timeout_too_large(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["queues"]["consumers"][0]["max_batch_timeout"] = 120
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW012", ids)

    def test_028_cfw013_invalid_cron_fields(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["triggers"]["crons"] = ["99 99 * * *"]
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW013", ids)

    def test_029_cfw013_every_minute_cron_flagged(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["triggers"]["crons"] = ["* * * * *"]
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW013", ids)

    def test_030_cfw014_wildcard_cors_with_credentials(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["cors"] = {"allow_origins": ["*"], "allow_credentials": True}
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW014", ids)

    def test_031_cfw015_missing_prod_env(self) -> None:
        cfg = _baseline_secure_wrangler()
        del cfg["env"]
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW015", ids)

    def test_032_cfw016_missing_sec_headers(self) -> None:
        cfg = _baseline_secure_wrangler()
        del cfg["env"]["production"]["security_headers"]["Content-Security-Policy"]
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW016", ids)

    def test_033_cfw017_kv_used_for_billing_ledger(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["kv_namespaces"][0]["purpose"] = "billing_ledger"
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW017", ids)

    def test_034_cfw017_kv_strong_consistency_flag(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["kv_namespaces"][0]["consistency_mode"] = "strong"
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW017", ids)

    def test_035_cfw018_missing_migrations_dir(self) -> None:
        cfg = _baseline_secure_wrangler()
        del cfg["env"]["production"]["d1_databases"][0]["migrations_dir"]
        ids = {f.rule_id for f in audit_wrangler_config(cfg)}
        self.assertIn("CFW018", ids)

    def test_036_sarif_export_structure(self) -> None:
        cfg = _baseline_secure_wrangler()
        cfg["env"]["production"]["workers_dev"] = True
        cfg["env"]["production"]["r2_buckets"][0]["public_access"] = True
        findings = audit_wrangler_config(cfg)
        sarif = export_sarif_210(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)

    def test_037_cli_list_rules_and_audit_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = auditor_main(["--list-rules"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(len(parsed), 18)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.json"
            p.write_text(json.dumps(_baseline_secure_wrangler()), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = auditor_main(["--config", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["summary"]["gate_passed"])

            bad = _baseline_secure_wrangler()
            bad["env"]["production"]["workers_dev"] = True
            p2 = Path(td) / "bad.json"
            p2.write_text(json.dumps(bad), encoding="utf-8")
            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc3 = auditor_main(["--config", str(p2), "--sarif"])
            self.assertEqual(rc3, 1)
            self.assertEqual(json.loads(buf3.getvalue())["version"], "2.1.0")


class TestD1ShardingAndConsistency(unittest.TestCase):
    def _make_router(self) -> D1ShardRouter:
        return D1ShardRouter([
            D1Shard("us-01", "DB_US_01", "us"),
            D1Shard("us-02", "DB_US_02", "us"),
            D1Shard("eu-01", "DB_EU_01", "eu"),
            D1Shard("eu-02", "DB_EU_02", "eu"),
            D1Shard("apac-01", "DB_APAC_01", "apac"),
            D1Shard("eu-ro", "DB_EU_RO", "eu", read_only=True),
        ])

    def test_038_router_deterministic_mapping(self) -> None:
        r = self._make_router()
        s1 = r.route("tenant-alpha", jurisdiction="us")
        s2 = r.route("tenant-alpha", jurisdiction="us")
        self.assertEqual(s1.shard_id, s2.shard_id)
        self.assertEqual(s1.jurisdiction, "us")

    def test_039_router_jurisdiction_isolation(self) -> None:
        r = self._make_router()
        for i in range(20):
            self.assertEqual(r.route(f"eu-org-{i}", jurisdiction="eu").jurisdiction, "eu")
            self.assertEqual(r.route(f"apac-org-{i}", jurisdiction="apac").jurisdiction, "apac")

    def test_040_router_pin_and_unpin_tenant(self) -> None:
        r = self._make_router()
        r.pin_tenant("ent-vip", "eu-02")
        self.assertEqual(r.route("ent-vip", jurisdiction="eu").shard_id, "eu-02")
        with self.assertRaises(ValueError):
            r.route("ent-vip", jurisdiction="us")
        self.assertTrue(r.unpin_tenant("ent-vip"))
        self.assertFalse(r.unpin_tenant("ent-vip"))

    def test_041_router_skips_readonly_for_writes(self) -> None:
        r = D1ShardRouter([
            D1Shard("eu-ro", "DB_EU_RO", "eu", read_only=True),
            D1Shard("eu-rw", "DB_EU_RW", "eu", read_only=False),
        ])
        for i in range(15):
            self.assertEqual(r.route(f"t-{i}", jurisdiction="eu", require_writable=True).shard_id, "eu-rw")

    def test_042_router_error_cases(self) -> None:
        with self.assertRaises(ValueError):
            D1ShardRouter([])
        with self.assertRaises(ValueError):
            D1ShardRouter([D1Shard("a", "B", "us"), D1Shard("a", "C", "us")])
        r = self._make_router()
        with self.assertRaises(KeyError):
            r.route("t1", jurisdiction="mars")
        with self.assertRaises(ValueError):
            r.route("   ")
        r.pin_tenant("ro-user", "eu-ro")
        with self.assertRaises(RuntimeError):
            r.route("ro-user", jurisdiction="eu", require_writable=True)

    def test_043_router_distribution_report(self) -> None:
        r = self._make_router()
        dist = r.distribution_report([f"tenant-{i}" for i in range(200)], jurisdiction="us")
        self.assertEqual(sum(dist.values()), 200)
        self.assertEqual(set(dist.keys()), {"us-01", "us-02"})

    def test_044_sql_auditor_safe_parameterized_queries(self) -> None:
        safe = [
            "SELECT id, email FROM users WHERE tenant_id = ? LIMIT 50",
            "INSERT INTO invoices (id, tenant_id, cents) VALUES (?, ?, ?)",
            "UPDATE subscriptions SET status = ? WHERE tenant_id = ? AND id = ?",
            "DELETE FROM sessions WHERE expires_at < ? AND tenant_id = ?",
        ]
        for q in safe:
            self.assertEqual(audit_d1_sql(q), [], f"Unexpected issue on: {q}")

    def test_045_sql_auditor_detects_all_vulnerabilities(self) -> None:
        self.assertIn("SQL000", {i.code for i in audit_d1_sql("   ")})
        self.assertIn("SQL001", {i.code for i in audit_d1_sql("SELECT * FROM users WHERE id = ${uid} LIMIT 1")})
        self.assertIn("SQL002", {i.code for i in audit_d1_sql("PRAGMA synchronous = OFF")})
        self.assertIn("SQL003", {i.code for i in audit_d1_sql("DELETE FROM audit_logs;")})
        self.assertIn("SQL004", {i.code for i in audit_d1_sql("UPDATE users SET role = 'admin'")})
        self.assertIn("SQL005", {i.code for i in audit_d1_sql("SELECT * FROM events")})
        self.assertIn("SQL006", {i.code for i in audit_d1_sql("SELECT 1; DROP TABLE users")})
        self.assertIn("SQL007", {i.code for i in audit_d1_sql("SELECT id FROM docs WHERE title LIKE '%edge%' LIMIT 10")})

    def test_046_session_bookmark_ryow_consistency(self) -> None:
        mgr = D1SessionBookmarkManager(primary_region="wnam")
        mgr.register_replica("weur", lag_lsn=0, latency_ms=6.0)
        mgr.register_replica("apac", lag_lsn=0, latency_ms=9.0)
        bm1 = mgr.commit_write()
        # Lagging replica cannot serve bm1 yet
        region, is_rep = mgr.select_read_node("weur", bookmark=bm1)
        self.assertEqual(region, "wnam")
        self.assertFalse(is_rep)
        # Advance replica -> now serves locally
        mgr.advance_replica("weur", 1)
        region2, is_rep2 = mgr.select_read_node("weur", bookmark=bm1)
        self.assertEqual(region2, "weur")
        self.assertTrue(is_rep2)

    def test_047_session_bookmark_tamper_detection_and_modes(self) -> None:
        mgr = D1SessionBookmarkManager()
        bm = mgr.commit_write()
        self.assertEqual(mgr.decode_bookmark(bm), 1)
        with self.assertRaises(ValueError):
            mgr.decode_bookmark(bm[:-1] + ("0" if bm[-1] != "0" else "1"))
        with self.assertRaises(ValueError):
            mgr.decode_bookmark("invalid")
        self.assertEqual(mgr.select_read_node("weur", mode="first-primary"), ("wnam", False))
        mgr.register_replica("weur", lag_lsn=1, latency_ms=5.0)
        self.assertEqual(mgr.select_read_node("weur", mode="first-unconstrained"), ("weur", True))

    def test_048_write_batch_coalescer_idempotency_and_backoff(self) -> None:
        c = WriteBatchCoalescer(max_batch_size=3, max_writes_per_sec=800)
        self.assertTrue(c.enqueue("evt-1", {"sql": "INSERT 1"}))
        self.assertFalse(c.enqueue("evt-1", {"sql": "INSERT 1"}))
        for i in range(2, 8):
            self.assertTrue(c.enqueue(f"evt-{i}", {"sql": f"INSERT {i}"}))
        batches = c.drain_batches()
        self.assertEqual([len(b) for b in batches], [3, 3, 1])
        self.assertEqual(c.drain_batches(), [])
        self.assertEqual(c.retry_backoff_ms(1), 100)
        self.assertEqual(c.retry_backoff_ms(4), 800)
        self.assertEqual(c.retry_backoff_ms(20), 10000)
        self.assertEqual(c.estimate_utilization_pct(400), 50.0)

    def test_049_migration_validator(self) -> None:
        ok = validate_d1_migration(
            "0001_create_tenants.sql",
            "CREATE TABLE IF NOT EXISTS tenants (id TEXT PRIMARY KEY); CREATE INDEX IF NOT EXISTS idx_t ON tenants(id);",
        )
        self.assertTrue(ok["valid"])
        bad = validate_d1_migration("bad.sql", "CREATE TABLE users (id TEXT); DROP TABLE old_users;")
        self.assertFalse(bad["valid"])
        self.assertGreaterEqual(len(bad["errors"]), 3)
        contract_ok = validate_d1_migration(
            "0012_drop_legacy_col.sql",
            "ALTER TABLE users DROP COLUMN legacy_flag;",
            allow_contract_phase=True,
        )
        self.assertTrue(contract_ok["valid"])


class TestR2PresignedAndCostGovernor(unittest.TestCase):
    def setUp(self) -> None:
        self.ak = _ephemeral_cred("r2ak")
        self.sk = _ephemeral_cred("r2sk")
        self.fixed_now = _dt.datetime(2026, 12, 13, 9, 0, 0, tzinfo=_dt.timezone.utc)

    def test_050_sigv4_get_sign_and_verify(self) -> None:
        res = generate_r2_presigned_url(
            account_id="acct123456",
            bucket="tenant-vault",
            object_key="tenant-42/reports/2027-q1.pdf",
            access_key_id=self.ak,
            secret_access_key=self.sk,
            method="GET",
            expires_seconds=300,
            tenant_prefix="tenant-42",
            now_utc=self.fixed_now,
        )
        ok, reason = verify_r2_presigned_url(
            url=res["url"],
            method="GET",
            secret_access_key=self.sk,
            now_utc=self.fixed_now + _dt.timedelta(seconds=120),
        )
        self.assertTrue(ok, reason)

    def test_051_sigv4_put_with_content_type(self) -> None:
        res = generate_r2_presigned_url(
            account_id="acct123456",
            bucket="tenant-vault",
            object_key="tenant-42/uploads/invoice.pdf",
            access_key_id=self.ak,
            secret_access_key=self.sk,
            method="PUT",
            expires_seconds=600,
            tenant_prefix="tenant-42",
            content_type="application/pdf",
            now_utc=self.fixed_now,
        )
        ok, reason = verify_r2_presigned_url(
            url=res["url"],
            method="PUT",
            secret_access_key=self.sk,
            content_type="application/pdf",
            now_utc=self.fixed_now + _dt.timedelta(seconds=30),
        )
        self.assertTrue(ok, reason)
        ok_bad_mime, reason_bad = verify_r2_presigned_url(
            url=res["url"],
            method="PUT",
            secret_access_key=self.sk,
            content_type="image/png",
            now_utc=self.fixed_now + _dt.timedelta(seconds=30),
        )
        self.assertFalse(ok_bad_mime)
        self.assertEqual(reason_bad, "signature_mismatch")

    def test_052_sigv4_rejects_expired_and_tampered_and_wrong_method(self) -> None:
        res = generate_r2_presigned_url(
            account_id="acct123456",
            bucket="tenant-vault",
            object_key="tenant-1/a.json",
            access_key_id=self.ak,
            secret_access_key=self.sk,
            method="GET",
            expires_seconds=120,
            now_utc=self.fixed_now,
        )
        ok_exp, r_exp = verify_r2_presigned_url(
            url=res["url"], method="GET", secret_access_key=self.sk,
            now_utc=self.fixed_now + _dt.timedelta(seconds=121),
        )
        self.assertFalse(ok_exp)
        self.assertEqual(r_exp, "expired")

        ok_m, r_m = verify_r2_presigned_url(
            url=res["url"], method="PUT", secret_access_key=self.sk, now_utc=self.fixed_now
        )
        self.assertFalse(ok_m)
        self.assertEqual(r_m, "signature_mismatch")

        ok_t, r_t = verify_r2_presigned_url(
            url=res["url"].replace("tenant-1/a.json", "tenant-2/a.json"),
            method="GET", secret_access_key=self.sk, now_utc=self.fixed_now,
        )
        self.assertFalse(ok_t)
        self.assertEqual(r_t, "signature_mismatch")

    def test_053_object_key_security_guards(self) -> None:
        with self.assertRaises(ValueError):
            validate_object_key("../etc/passwd")
        with self.assertRaises(ValueError):
            validate_object_key("/leading/slash.png")
        with self.assertRaises(ValueError):
            validate_object_key("dir//double.png")
        with self.assertRaises(ValueError):
            validate_object_key("bad\x00null.png")
        with self.assertRaises(PermissionError):
            validate_object_key("tenant-b/file.pdf", tenant_prefix="tenant-a")

    def test_054_ttl_and_mime_guards(self) -> None:
        with self.assertRaises(ValueError):
            generate_r2_presigned_url(
                account_id="a", bucket="b", object_key="t/x.pdf",
                access_key_id=self.ak, secret_access_key=self.sk,
                expires_seconds=3600, max_ttl_seconds=900,
            )
        with self.assertRaises(ValueError):
            generate_r2_presigned_url(
                account_id="a", bucket="b", object_key="t/x.exe",
                access_key_id=self.ak, secret_access_key=self.sk,
                method="PUT", content_type="application/x-msdownload",
            )

    def test_055_edge_cache_headers(self) -> None:
        pub = build_edge_cache_headers(
            visibility="public", max_age_sec=60, s_maxage_sec=3600, swr_sec=300, immutable=True, payload_bytes=b"hello"
        )
        self.assertIn("s-maxage=3600", pub["Cache-Control"])
        self.assertIn("stale-while-revalidate=300", pub["Cache-Control"])
        self.assertIn("immutable", pub["Cache-Control"])
        self.assertIn("ETag", pub)
        self.assertEqual(pub["Vary"], "Accept-Encoding")

        priv = build_edge_cache_headers(visibility="private", max_age_sec=0)
        self.assertIn("Authorization", priv["Vary"])
        ns = build_edge_cache_headers(visibility="no-store", max_age_sec=0)
        self.assertIn("no-store", ns["Cache-Control"])

    def test_056_cost_governor_normal_throttle_and_circuit_open(self) -> None:
        normal = estimate_cloudflare_monthly_cost(
            EdgeUsageMetrics(
                worker_requests=8_000_000, avg_cpu_ms=2.0,
                d1_rows_read=5_000_000_000, d1_rows_written=10_000_000, d1_storage_gb=2.0,
                r2_storage_gb=50.0, r2_class_a_ops=500_000, r2_class_b_ops=4_000_000, r2_egress_gb=2000.0,
            ),
            monthly_budget_usd=50.0,
        )
        self.assertEqual(normal["circuit_breaker_state"], "NORMAL")
        self.assertEqual(normal["r2_egress_usd"], 0.0)
        self.assertEqual(normal["aws_s3_egress_savings_usd"], 180.0)

        throttle = estimate_cloudflare_monthly_cost(
            EdgeUsageMetrics(
                worker_requests=100_000_000, avg_cpu_ms=5.0,
                d1_rows_read=30_000_000_000, d1_rows_written=70_000_000, d1_storage_gb=12.0,
                r2_storage_gb=500.0, r2_class_a_ops=2_000_000, r2_class_b_ops=20_000_000, r2_egress_gb=10_000.0,
            ),
            monthly_budget_usd=90.0,
        )
        self.assertEqual(throttle["circuit_breaker_state"], "THROTTLE")

        open_cb = estimate_cloudflare_monthly_cost(
            EdgeUsageMetrics(
                worker_requests=500_000_000, avg_cpu_ms=10.0,
                d1_rows_read=50_000_000_000, d1_rows_written=200_000_000, d1_storage_gb=40.0,
                r2_storage_gb=2000.0, r2_class_a_ops=10_000_000, r2_class_b_ops=80_000_000, r2_egress_gb=25_000.0,
                queue_operations=50_000_000,
            ),
            monthly_budget_usd=100.0,
        )
        self.assertEqual(open_cb["circuit_breaker_state"], "CIRCUIT_OPEN")


# --- Programmatically Registered Parameterized Matrix Tests (reaching 220 total independent tests) ---

def _attach_matrix_tests() -> None:
    # 1) 40 sensitive variable name patterns for CFW002
    sensitive_names = [
        "STRIPE_SECRET", "PADDLE_API_KEY", "AUTH_TOKEN", "DB_PASSWORD", "ADMIN_PASSWD",
        "RSA_PRIVATE_KEY", "OAUTH_AUTH_KEY", "WEBHOOK_SIGNING_KEY", "SESSION_JWT_KEY", "CF_WEBHOOK_KEY",
        "POSTGRES_DB_PASS", "R2_ACCESS_KEY", "OPENAI_API_KEY", "RESEND_API_KEY", "GITHUB_TOKEN",
        "HMAC_SECRET", "ENCRYPTION_SECRET", "MASTER_PASSWORD", "SIGNING_PRIVATE_KEY", "INTERNAL_AUTH_TOKEN",
    ]
    for idx, var_name in enumerate(sensitive_names, start=57):
        def _make_var_test(vn: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = _baseline_secure_wrangler()
                cfg["env"]["production"]["vars"][vn] = _ephemeral_cred("dyn")
                self.assertIn("CFW002", {f.rule_id for f in audit_wrangler_config(cfg)})
            return _t
        setattr(TestWranglerAuditor, f"test_{idx:03d}_cfw002_sensitive_{var_name.lower()}", _make_var_test(var_name))

    # 2) 24 valid & invalid cron expressions for CFW013
    valid_crons = [
        "*/5 * * * *", "*/10 * * * *", "0 * * * *", "0 0 * * *", "30 2 * * 1-5",
        "15 4 1 * *", "0 6,18 * * *", "5-55/10 * * * *", "0 12 * * 0", "45 23 15 1,7 *",
    ]
    invalid_crons = [
        "* * * *", "60 * * * *", "* 24 * * *", "* * 32 * *", "* * * 13 *",
        "* * * * 9", "*/0 * * * *", "10-5 * * * *", "hourly", "* * * * * *",
        "abc * * * *", "* * 0 * *", "0 0 * 0 *", "* * * * *",
    ]
    cur = 77
    for c_expr in valid_crons:
        def _make_vc(expr: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = _baseline_secure_wrangler()
                cfg["env"]["production"]["triggers"]["crons"] = [expr]
                self.assertNotIn("CFW013", {f.rule_id for f in audit_wrangler_config(cfg)})
            return _t
        setattr(TestWranglerAuditor, f"test_{cur:03d}_valid_cron", _make_vc(c_expr))
        cur += 1

    for c_expr in invalid_crons:
        def _make_ic(expr: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = _baseline_secure_wrangler()
                cfg["env"]["production"]["triggers"]["crons"] = [expr]
                self.assertIn("CFW013", {f.rule_id for f in audit_wrangler_config(cfg)})
            return _t
        setattr(TestWranglerAuditor, f"test_{cur:03d}_invalid_cron", _make_ic(c_expr))
        cur += 1

    # 3) 20 D1 shard jurisdiction & stability matrix tests
    tenants = [f"acme-corp-{i:03d}" for i in range(20)]
    for t_idx, tid in enumerate(tenants):
        jur = ("us", "eu", "apac")[t_idx % 3]
        def _make_route_t(t_id: str, j: str):
            def _t(self: TestD1ShardingAndConsistency) -> None:
                r = self._make_router()
                sh = r.route(t_id, jurisdiction=j, require_writable=True)
                self.assertEqual(sh.jurisdiction, j)
                self.assertFalse(sh.read_only)
            return _t
        setattr(TestD1ShardingAndConsistency, f"test_{cur:03d}_route_{jur}_{t_idx:02d}", _make_route_t(tid, jur))
        cur += 1

    # 4) 24 D1 SQL safety matrix tests (12 safe + 12 unsafe)
    safe_sqls = [
        "SELECT id FROM tenants WHERE slug = ? LIMIT 1",
        "SELECT COUNT(*) FROM invoices WHERE tenant_id = ? AND status = ?",
        "INSERT INTO events (id, tenant_id, payload) VALUES (?, ?, ?)",
        "UPDATE tenants SET plan = ? WHERE id = ?",
        "DELETE FROM tokens WHERE id = ? AND tenant_id = ?",
        "SELECT id, created_at FROM jobs WHERE state = ? ORDER BY created_at DESC LIMIT 25",
        "SELECT id FROM docs WHERE title LIKE 'edge%' LIMIT 20",
        "INSERT OR IGNORE INTO idempotency_keys (k, created_at) VALUES (?, ?)",
        "UPDATE quotas SET used = used + ? WHERE tenant_id = ?",
        "SELECT a.id, b.amount FROM tenants a JOIN invoices b ON a.id = b.tenant_id WHERE a.id = ? LIMIT 100",
        "DELETE FROM cache_entries WHERE tenant_id = ? AND ttl_epoch < ?",
        "SELECT id FROM users WHERE email = ? AND deleted_at IS NULL LIMIT 1",
    ]
    unsafe_sqls = [
        ("SELECT * FROM invoices", "SQL005"),
        ("SELECT * FROM tenants WHERE active = 1", "SQL005"),
        ("DELETE FROM sessions", "SQL003"),
        ("DELETE FROM api_keys;", "SQL003"),
        ("UPDATE invoices SET paid = 1", "SQL004"),
        ("UPDATE tenants SET plan = 'enterprise'", "SQL004"),
        ("PRAGMA synchronous = OFF", "SQL002"),
        ("PRAGMA journal_mode = MEMORY", "SQL002"),
        ("PRAGMA writable_schema = ON", "SQL002"),
        ("SELECT id FROM users WHERE email = '${email}' LIMIT 1", "SQL001"),
        ("SELECT id FROM users WHERE name LIKE '%admin%' LIMIT 10", "SQL007"),
        ("SELECT 1; DELETE FROM users WHERE id = 1", "SQL006"),
    ]
    for q in safe_sqls:
        def _make_sq(sql: str):
            def _t(self: unittest.TestCase) -> None:
                self.assertEqual(audit_d1_sql(sql), [])
            return _t
        setattr(TestD1ShardingAndConsistency, f"test_{cur:03d}_safe_sql", _make_sq(q))
        cur += 1

    for q, code in unsafe_sqls:
        def _make_uq(sql: str, exp: str):
            def _t(self: unittest.TestCase) -> None:
                self.assertIn(exp, {i.code for i in audit_d1_sql(sql)})
            return _t
        setattr(TestD1ShardingAndConsistency, f"test_{cur:03d}_unsafe_sql_{code.lower()}", _make_uq(q, code))
        cur += 1

    # 5) 20 R2 object key validation matrix tests (10 valid + 10 invalid)
    valid_keys = [
        "tenant-1/docs/report.pdf", "org_a/2027/01/invoice-100.json", "t9/media/banner.webp",
        "u42/exports/data.csv", "a/b/c/d/e/file.zip", "tenant-x/video/clip_01.mp4",
        "t1/img/photo.jpg", "t1/img/logo.png", "workspace-9/backup.tar.gz", "k0/v1.0.2/manifest.json",
    ]
    invalid_keys = [
        "", "../secret.txt", "tenant-1/../tenant-2/file.pdf", "/abs/path.pdf",
        "tenant-1//file.pdf", "tenant-1\\file.pdf", "tenant-1/bad name.pdf",
        "tenant-1/file\x00.pdf", ".hidden/file.pdf", "a" * 520,
    ]
    for k in valid_keys:
        def _make_vk(ok_key: str):
            def _t(self: unittest.TestCase) -> None:
                self.assertEqual(validate_object_key(ok_key), ok_key)
            return _t
        setattr(TestR2PresignedAndCostGovernor, f"test_{cur:03d}_valid_r2_key", _make_vk(k))
        cur += 1

    for k in invalid_keys:
        def _make_ik(bad_key: str):
            def _t(self: unittest.TestCase) -> None:
                with self.assertRaises(ValueError):
                    validate_object_key(bad_key)
            return _t
        setattr(TestR2PresignedAndCostGovernor, f"test_{cur:03d}_invalid_r2_key", _make_ik(k))
        cur += 1

    # 6) 16 R2 SigV4 MIME & method round-trip tests
    for mime in sorted(ALLOWED_UPLOAD_MIMES):
        def _make_mime_t(m: str):
            def _t(self: TestR2PresignedAndCostGovernor) -> None:
                res = generate_r2_presigned_url(
                    account_id="acct999",
                    bucket="vault",
                    object_key="t1/asset.bin",
                    access_key_id=self.ak,
                    secret_access_key=self.sk,
                    method="PUT",
                    expires_seconds=180,
                    content_type=m,
                    now_utc=self.fixed_now,
                )
                ok, reason = verify_r2_presigned_url(
                    url=res["url"], method="PUT", secret_access_key=self.sk,
                    content_type=m, now_utc=self.fixed_now + _dt.timedelta(seconds=60),
                )
                self.assertTrue(ok, reason)
            return _t
        setattr(TestR2PresignedAndCostGovernor, f"test_{cur:03d}_sigv4_mime", _make_mime_t(mime))
        cur += 1

    for ttl in (1, 30, 60, 120, 300, 600, 899, 900):
        def _make_ttl_t(sec: int):
            def _t(self: TestR2PresignedAndCostGovernor) -> None:
                res = generate_r2_presigned_url(
                    account_id="acct999", bucket="vault", object_key="t1/doc.pdf",
                    access_key_id=self.ak, secret_access_key=self.sk,
                    method="GET", expires_seconds=sec, now_utc=self.fixed_now,
                )
                ok, _ = verify_r2_presigned_url(
                    url=res["url"], method="GET", secret_access_key=self.sk,
                    now_utc=self.fixed_now + _dt.timedelta(seconds=sec),
                )
                self.assertTrue(ok)
                ok2, reason2 = verify_r2_presigned_url(
                    url=res["url"], method="GET", secret_access_key=self.sk,
                    now_utc=self.fixed_now + _dt.timedelta(seconds=sec + 1),
                )
                self.assertFalse(ok2)
                self.assertEqual(reason2, "expired")
            return _t
        setattr(TestR2PresignedAndCostGovernor, f"test_{cur:03d}_sigv4_ttl_{ttl}s", _make_ttl_t(ttl))
        cur += 1

    # 7) 20 Cost estimator monotonicity & edge-tier tests
    for idx_tier in range(20):
        req_m = (idx_tier + 1) * 15_000_000
        egress_gb = (idx_tier + 1) * 500.0
        def _make_cost_t(reqs: int, eg: float):
            def _t(self: unittest.TestCase) -> None:
                rep = estimate_cloudflare_monthly_cost(
                    EdgeUsageMetrics(
                        worker_requests=reqs, avg_cpu_ms=2.5,
                        d1_rows_read=reqs * 10, d1_rows_written=reqs // 5, d1_storage_gb=4.0,
                        r2_storage_gb=100.0, r2_class_a_ops=500_000, r2_class_b_ops=5_000_000,
                        r2_egress_gb=eg, queue_operations=reqs // 20,
                    ),
                    monthly_budget_usd=500.0,
                )
                self.assertEqual(rep["r2_egress_usd"], 0.0)
                self.assertAlmostEqual(rep["aws_s3_egress_savings_usd"], round(eg * 0.09, 2), places=2)
                self.assertGreaterEqual(rep["total_monthly_usd"], 5.0)
            return _t
        setattr(TestR2PresignedAndCostGovernor, f"test_{cur:03d}_cost_tier_{idx_tier:02d}", _make_cost_t(req_m, egress_gb))
        cur += 1

    # 8) 20 Migration & Backoff & Bookmark sequence tests
    for step in range(1, 21):
        def _make_seq_t(n: int):
            def _t(self: unittest.TestCase) -> None:
                mgr = D1SessionBookmarkManager()
                bm = ""
                for _ in range(n):
                    bm = mgr.commit_write()
                self.assertEqual(mgr.decode_bookmark(bm), n)
                bo = WriteBatchCoalescer.retry_backoff_ms(n)
                self.assertLessEqual(bo, 10000)
                mig = validate_d1_migration(f"{n:04d}_step_migration.sql", "CREATE TABLE IF NOT EXISTS t_x (id TEXT);")
                self.assertTrue(mig["valid"])
            return _t
        setattr(TestD1ShardingAndConsistency, f"test_{cur:03d}_bookmark_backoff_mig_{step:02d}", _make_seq_t(step))
        cur += 1

    # 9) 10 extra edge cache & negative metric validation tests
    for vis in ("public", "private", "no-store"):
        for age in (0, 60, 3600):
            def _make_cache_t(v: str, a: int):
                def _t(self: unittest.TestCase) -> None:
                    h = build_edge_cache_headers(visibility=v, max_age_sec=a, payload_bytes=f"{v}:{a}".encode())
                    self.assertIn("Cache-Control", h)
                    self.assertIn("ETag", h)
                return _t
            setattr(TestR2PresignedAndCostGovernor, f"test_{cur:03d}_cache_{vis}_{age}", _make_cache_t(vis, age))
            cur += 1

    def _neg_metric_test(self: unittest.TestCase) -> None:
        with self.assertRaises(ValueError):
            estimate_cloudflare_monthly_cost(
                EdgeUsageMetrics(-1, 1.0, 0, 0, 0.0, 0.0, 0, 0, 0.0)
            )
    setattr(TestR2PresignedAndCostGovernor, f"test_{cur:03d}_negative_metrics_rejected", _neg_metric_test)
    cur += 1


_attach_matrix_tests()


if __name__ == "__main__":
    unittest.main()
