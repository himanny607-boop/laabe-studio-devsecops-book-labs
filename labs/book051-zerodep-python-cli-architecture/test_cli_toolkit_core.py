#!/usr/bin/env python3
"""Deterministic unit & subprocess test suite for cli_toolkit_core.py.

Uses exclusively Python's built-in unittest module with zero external test
runners, zero network calls, fixed virtual clocks, isolated temporary
directories, and subprocess end-to-end verification.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

# Allow direct discovery from code_samples/ without creating bytecode.
CODE_DIR = Path(__file__).resolve().parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import cli_toolkit_core as core

TEST_SIGNING_MATERIAL = "laabe-studio-deterministic-hmac-material-2026"
FIXED_EPOCH = 1770000000  # 2026-02-02T02:40:00Z


class TestOutputRendererAndExitCodes(unittest.TestCase):
    """Tests 1-5: Exit code contract and dual TTY/JSON stream separation."""

    def test_01_exit_codes_are_unique_and_posix_aligned(self) -> None:
        values = [int(c) for c in core.ExitCode]
        self.assertEqual(len(values), len(set(values)))
        self.assertEqual(int(core.ExitCode.OK), 0)
        self.assertEqual(int(core.ExitCode.USAGE_ERROR), 2)
        self.assertEqual(int(core.ExitCode.LICENSE_ERROR), 6)
        self.assertEqual(int(core.ExitCode.INTERRUPTED), 130)

    def test_02_renderer_text_writes_data_stdout_and_notes_stderr(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        renderer = core.OutputRenderer("text", stdout=out, stderr=err, clock=core.FixedClock(FIXED_EPOCH))
        renderer.emit_note("starting scan")
        renderer.emit_result("scan", {"files": 3}, ["Line A", "Line B"])
        self.assertEqual(out.getvalue(), "Line A\nLine B\n")
        self.assertIn("[info] starting scan", err.getvalue())

    def test_03_renderer_quiet_suppresses_stderr_notes(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        renderer = core.OutputRenderer("text", stdout=out, stderr=err, quiet=True)
        renderer.emit_note("should be hidden")
        self.assertEqual(err.getvalue(), "")

    def test_04_renderer_json_envelope_schema_and_determinism(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        clock = core.FixedClock(FIXED_EPOCH)
        renderer = core.OutputRenderer("json", stdout=out, stderr=err, clock=clock)
        renderer.emit_result("doctor", {"healthy": True}, ["ignored text"])
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["schema_version"], core.SCHEMA_ENVELOPE_VERSION)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["command"], "doctor")
        self.assertEqual(parsed["exit_code"], 0)
        self.assertEqual(parsed["timestamp_utc"], clock.now_iso())
        self.assertEqual(parsed["data"], {"healthy": True})
        self.assertIsNone(parsed["error"])

    def test_05_renderer_json_error_envelope_and_invalid_format_rejection(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        renderer = core.OutputRenderer("json", stdout=out, stderr=err, clock=core.FixedClock(FIXED_EPOCH))
        renderer.emit_error("scan", "missing dir", core.ExitCode.IO_ERROR)
        parsed = json.loads(out.getvalue())
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["exit_code"], int(core.ExitCode.IO_ERROR))
        self.assertEqual(parsed["error"]["code"], "IO_ERROR")
        with self.assertRaises(core.ConfigError):
            core.OutputRenderer("yaml")


class TestLayeredConfigAndPosixHygiene(unittest.TestCase):
    """Tests 6-12: Precedence layers, TOML/JSON parsing, provenance, and 0600 permissions."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_06_default_config_provenance_is_all_default(self) -> None:
        cfg = core.resolve_layered_config(env={})
        self.assertEqual(cfg.output_format, "text")
        self.assertEqual(cfg.max_file_mb, 64)
        self.assertFalse(cfg.follow_symlinks)
        for key in core.DEFAULT_CONFIG_VALUES:
            self.assertEqual(cfg.provenance[key], "default")

    def test_07_toml_config_overrides_defaults(self) -> None:
        toml_path = self.root / "ltcli.toml"
        toml_path.write_text(
            '[toolkit]\n'
            'db_path = "custom/ledger.db"\n'
            'max_file_mb = 128\n'
            'output_format = "json"\n',
            encoding="utf-8",
        )
        cfg = core.resolve_layered_config(config_path=toml_path, env={})
        self.assertEqual(cfg.db_path, "custom/ledger.db")
        self.assertEqual(cfg.max_file_mb, 128)
        self.assertEqual(cfg.output_format, "json")
        self.assertEqual(cfg.provenance["db_path"], "file:ltcli.toml")

    def test_08_json_config_overrides_defaults(self) -> None:
        json_path = self.root / "ltcli.json"
        json_path.write_text(
            json.dumps({"toolkit": {"report_title": "JSON Workspace", "follow_symlinks": True}}),
            encoding="utf-8",
        )
        cfg = core.resolve_layered_config(config_path=json_path, env={})
        self.assertEqual(cfg.report_title, "JSON Workspace")
        self.assertTrue(cfg.follow_symlinks)
        self.assertEqual(cfg.provenance["report_title"], "file:ltcli.json")

    def test_09_env_beats_file_and_cli_beats_env(self) -> None:
        toml_path = self.root / "ltcli.toml"
        toml_path.write_text(
            '[toolkit]\ndb_path = "from_file.db"\noutput_format = "text"\nmax_file_mb = 32\n',
            encoding="utf-8",
        )
        env = {
            "LTCLI_DB_PATH": "from_env.db",
            "LTCLI_OUTPUT_FORMAT": "json",
            "LTCLI_MAX_FILE_MB": "96",
            "LTCLI_IGNORE_PATTERNS": "*.log,build/*",
        }
        cfg = core.resolve_layered_config(
            config_path=toml_path,
            env=env,
            cli_overrides={"db_path": "from_cli.db"},
        )
        self.assertEqual(cfg.db_path, "from_cli.db")
        self.assertEqual(cfg.provenance["db_path"], "cli_flag")
        self.assertEqual(cfg.output_format, "json")
        self.assertEqual(cfg.provenance["output_format"], "env:LTCLI_OUTPUT_FORMAT")
        self.assertEqual(cfg.max_file_mb, 96)
        self.assertEqual(cfg.ignore_patterns, ("*.log", "build/*"))

    def test_10_invalid_config_values_raise_config_error(self) -> None:
        with self.assertRaises(core.ConfigError):
            core.resolve_layered_config(env={"LTCLI_MAX_FILE_MB": "-5"})
        with self.assertRaises(core.ConfigError):
            core.resolve_layered_config(env={"LTCLI_FOLLOW_SYMLINKS": "maybe"})
        with self.assertRaises(core.ConfigError):
            core.resolve_layered_config(env={"LTCLI_OUTPUT_FORMAT": "xml"})

    def test_11_malformed_toml_and_unsupported_extension_raise_config_error(self) -> None:
        bad_toml = self.root / "broken.toml"
        bad_toml.write_text("[toolkit\nmax_file_mb = ???\n", encoding="utf-8")
        with self.assertRaises(core.ConfigError):
            core.load_config_file(bad_toml)

        bad_ext = self.root / "settings.ini"
        bad_ext.write_text("[toolkit]\n", encoding="utf-8")
        with self.assertRaises(core.ConfigError):
            core.load_config_file(bad_ext)

    def test_12_write_default_config_enforces_posix_0600_and_strict_check(self) -> None:
        cfg_file = self.root / "secure.toml"
        core.write_default_config_toml(cfg_file)
        ok, mode = core.check_posix_mode_strict(cfg_file, 0o600)
        self.assertTrue(ok)
        if os.name == "posix":
            self.assertEqual(mode, 0o600)
            os.chmod(cfg_file, 0o644)
            ok_after, mode_after = core.check_posix_mode_strict(cfg_file, 0o600)
            self.assertFalse(ok_after)
            self.assertEqual(mode_after, 0o644)


class TestSqliteLedgerStore(unittest.TestCase):
    """Tests 13-19: WAL mode, STRICT enforcement, migrations, rollups, and rollback."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "ledger.sqlite3"
        self.clock = core.FixedClock(FIXED_EPOCH)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_13_wal_mode_migrations_and_idempotency(self) -> None:
        with core.LedgerStore(self.db_path, clock=self.clock) as store:
            self.assertEqual(store.journal_mode(), "wal")
            self.assertEqual(store.schema_version(), 3)
            self.assertTrue(store.integrity_ok())
            second_pass = store.apply_migrations()
            self.assertEqual(second_pass, [])

    def test_14_strict_table_rejects_wrong_column_types(self) -> None:
        with core.LedgerStore(self.db_path, clock=self.clock) as store:
            with self.assertRaises(sqlite3.IntegrityError):
                store._conn.execute(
                    "INSERT INTO scan_runs(root_path, scanned_at_utc, file_count, total_bytes, tree_digest) "
                    "VALUES ('/x', '2026-01-01T00:00:00Z', 'not-an-int', 10, 'abc')"
                )

    def test_15_record_scan_persists_artifacts_and_extension_breakdown(self) -> None:
        recs = [
            core.FileRecord("a.py", 120, "1" * 64, ".py", 100),
            core.FileRecord("b.py", 80, "2" * 64, ".py", 101),
            core.FileRecord("README.md", 300, "3" * 64, ".md", 102),
        ]
        with core.LedgerStore(self.db_path, clock=self.clock) as store:
            run_id = store.record_scan("/workspace", recs, "d" * 64)
            self.assertEqual(run_id, 1)
            loaded = store.get_run_artifacts(run_id)
            self.assertEqual(set(loaded.keys()), {"a.py", "b.py", "README.md"})
            breakdown = store.get_extension_breakdown(run_id)
            self.assertEqual(breakdown[0], (".md", 1, 300))
            self.assertEqual(breakdown[1], (".py", 2, 200))

    def test_16_foreign_key_cascade_deletes_artifacts(self) -> None:
        recs = [core.FileRecord("main.py", 42, "a" * 64, ".py", 1)]
        with core.LedgerStore(self.db_path, clock=self.clock) as store:
            run_id = store.record_scan("/workspace", recs, "b" * 64)
            with store._conn:
                store._conn.execute("DELETE FROM scan_runs WHERE run_id = ?", (run_id,))
            remaining = store.get_run_artifacts(run_id)
            self.assertEqual(remaining, {})

    def test_17_wal_checkpoint_truncate_and_audit_events(self) -> None:
        with core.LedgerStore(self.db_path, clock=self.clock) as store:
            ev_id = store.log_audit_event("doctor", "info", "All checks green", {"ok": True})
            self.assertGreater(ev_id, 0)
            events = store.list_audit_events(limit=5)
            self.assertEqual(events[0]["category"], "doctor")
            busy, log_frames, checkpointed = store.checkpoint_truncate()
            self.assertEqual(busy, 0)
            self.assertGreaterEqual(log_frames, 0)
            self.assertGreaterEqual(checkpointed, 0)

    def test_18_entitlement_cache_upserts_cleanly(self) -> None:
        with core.LedgerStore(self.db_path, clock=self.clock) as store:
            store.cache_entitlement("LTCLI-PRO", "dev@example.com", "pro", FIXED_EPOCH + 1000, "h1")
            store.cache_entitlement("LTCLI-PRO", "dev@example.com", "team", FIXED_EPOCH + 5000, "h2")
            row = store._conn.execute(
                "SELECT tier, envelope_digest FROM entitlement_cache WHERE product_code = ?",
                ("LTCLI-PRO",),
            ).fetchone()
            self.assertEqual(row["tier"], "team")
            self.assertEqual(row["envelope_digest"], "h2")

    def test_19_database_file_gets_0600_mode_on_posix(self) -> None:
        with core.LedgerStore(self.db_path, clock=self.clock):
            pass
        if os.name == "posix":
            ok, mode = core.check_posix_mode_strict(self.db_path, 0o600)
            self.assertTrue(ok)
            self.assertEqual(mode, 0o600)


class TestFilePipelineAndAtomicWrites(unittest.TestCase):
    """Tests 20-25: Streaming SHA-256, ignore filters, symlink isolation, delta, atomic writes."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_20_streaming_sha256_matches_direct_hashlib_across_chunks(self) -> None:
        blob = (b"zero-dependency-python-cli-" * 7500)  # > 190 KiB across multiple chunks
        fpath = self.root / "blob.bin"
        fpath.write_bytes(blob)
        expected = hashlib.sha256(blob).hexdigest()
        self.assertEqual(core.hash_file_sha256(fpath, chunk_size=4096), expected)
        self.assertEqual(core.hash_file_sha256(fpath, chunk_size=65536), expected)

    def test_21_scan_directory_is_deterministic_and_honors_ignores(self) -> None:
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")
        (self.root / "README.md").write_text("# Doc\n", encoding="utf-8")
        (self.root / "__pycache__").mkdir()
        (self.root / "__pycache__" / "app.cpython-314.pyc").write_bytes(b"\x00\x01")
        (self.root / ".git").mkdir()
        (self.root / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

        recs1, digest1 = core.scan_directory(self.root)
        recs2, digest2 = core.scan_directory(self.root)
        self.assertEqual([r.rel_path for r in recs1], ["README.md", "src/app.py"])
        self.assertEqual(digest1, digest2)

    def test_22_scan_directory_skips_symlinks_by_default_preventing_cycles(self) -> None:
        sub = self.root / "sub"
        sub.mkdir()
        (sub / "real.txt").write_text("real", encoding="utf-8")
        if os.name == "posix":
            os.symlink(self.root, sub / "loop_back")
            os.symlink(sub / "real.txt", self.root / "link.txt")
        recs, _ = core.scan_directory(self.root, follow_symlinks=False)
        self.assertEqual([r.rel_path for r in recs], ["sub/real.txt"])

    def test_23_scan_directory_nonexistent_raises_storage_error(self) -> None:
        with self.assertRaises(core.StorageError):
            core.scan_directory(self.root / "does_not_exist")

    def test_24_diff_snapshots_classifies_added_modified_removed_unchanged(self) -> None:
        prev = {
            "keep.py": core.FileRecord("keep.py", 10, "aaa", ".py", 1),
            "edit.py": core.FileRecord("edit.py", 10, "bbb", ".py", 1),
            "drop.py": core.FileRecord("drop.py", 10, "ccc", ".py", 1),
        }
        curr = {
            "keep.py": core.FileRecord("keep.py", 10, "aaa", ".py", 1),
            "edit.py": core.FileRecord("edit.py", 12, "ddd", ".py", 2),
            "new.py": core.FileRecord("new.py", 5, "eee", ".py", 2),
        }
        delta = core.diff_snapshots(prev, curr)
        self.assertEqual(delta.added, ("new.py",))
        self.assertEqual(delta.modified, ("edit.py",))
        self.assertEqual(delta.removed, ("drop.py",))
        self.assertEqual(delta.unchanged, 1)

    def test_25_atomic_write_replaces_cleanly_with_zero_temp_residue(self) -> None:
        target = self.root / "nested" / "state.json"
        core.atomic_write_text(target, '{"v":1}\n', mode=0o600)
        core.atomic_write_text(target, '{"v":2}\n', mode=0o600)
        self.assertEqual(target.read_text(encoding="utf-8"), '{"v":2}\n')
        leftovers = [p.name for p in target.parent.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])


class TestHtml5AndInlineSvgReports(unittest.TestCase):
    """Tests 26-30: XML-valid inline SVG, XSS escaping, zero CDN, empty-state handling."""

    def test_26_distribution_svg_is_valid_xml(self) -> None:
        svg = core.render_distribution_svg([(".py", 12, 48000), (".md", 4, 12000), ("(no-ext)", 1, 512)])
        root = ET.fromstring(svg)
        self.assertTrue(root.tag.endswith("svg"))
        self.assertIn(".py", svg)

    def test_27_run_trend_svg_is_valid_xml_with_multi_and_single_runs(self) -> None:
        runs = [
            {"run_id": 3, "file_count": 40, "total_bytes": 4000, "tree_digest": "c" * 64},
            {"run_id": 2, "file_count": 32, "total_bytes": 3200, "tree_digest": "b" * 64},
            {"run_id": 1, "file_count": 20, "total_bytes": 2000, "tree_digest": "a" * 64},
        ]
        svg_multi = core.render_run_trend_svg(runs)
        root_multi = ET.fromstring(svg_multi)
        self.assertTrue(root_multi.tag.endswith("svg"))
        self.assertIn("<polyline", svg_multi)

        svg_single = core.render_run_trend_svg(runs[:1])
        root_single = ET.fromstring(svg_single)
        self.assertTrue(root_single.tag.endswith("svg"))

    def test_28_empty_state_svgs_remain_valid_xml(self) -> None:
        self.assertTrue(ET.fromstring(core.render_distribution_svg([])).tag.endswith("svg"))
        self.assertTrue(ET.fromstring(core.render_run_trend_svg([])).tag.endswith("svg"))

    def test_29_html_report_escapes_xss_payloads_everywhere(self) -> None:
        xss = '<script>alert("xss")</script>'
        report = core.build_diagnostic_html_report(
            title=f"Diag {xss}",
            runs=[{"run_id": 1, "file_count": 1, "total_bytes": 10, "tree_digest": "f" * 64}],
            breakdown=[(xss, 1, 10)],
            audit_events=[
                {
                    "occurred_at_utc": "2026-02-02T00:00:00Z",
                    "category": xss,
                    "severity": "warn",
                    "summary": f"Saw {xss}",
                }
            ],
            generated_at_utc="2026-02-02T00:00:00Z",
        )
        self.assertNotIn("<script>alert", report)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", report)

    def test_30_html_report_has_zero_external_cdn_links(self) -> None:
        report = core.build_diagnostic_html_report("Clean Report", [], [], [], "2026-02-02T00:00:00Z")
        stripped_ns = report.replace('xmlns="http://www.w3.org/2000/svg"', "")
        self.assertNotIn("http://", stripped_ns)
        self.assertNotIn("https://", stripped_ns)
        self.assertNotIn("<script", report.lower())
        self.assertNotIn("<link", report.lower())
        self.assertIn("<!DOCTYPE html>", report)


class TestOfflineCommercialLicensing(unittest.TestCase):
    """Tests 31-38: Signed entitlement envelopes, tampering, expiry, product/tier/feature gating."""

    def test_31_issue_and_verify_valid_entitlement_roundtrip(self) -> None:
        env = core.issue_entitlement_envelope(
            signing_material=TEST_SIGNING_MATERIAL,
            product_code="LTCLI-PRO",
            holder_email="Alice@Example.COM",
            tier="pro",
            issued_at=FIXED_EPOCH,
            valid_days=365,
            seat_count=3,
        )
        self.assertTrue(env.startswith("LS1."))
        claims = core.verify_entitlement_envelope(
            envelope=env,
            signing_material=TEST_SIGNING_MATERIAL,
            expected_product_code="LTCLI-PRO",
            now_epoch=FIXED_EPOCH + 3600,
            required_tier="pro",
            required_feature="report",
        )
        self.assertEqual(claims.holder_email, "alice@example.com")
        self.assertEqual(claims.tier, "pro")
        self.assertEqual(claims.seat_count, 3)
        self.assertTrue(claims.has_feature("diff"))

    def test_32_payload_single_character_tamper_rejected(self) -> None:
        env = core.issue_entitlement_envelope(
            TEST_SIGNING_MATERIAL, "LTCLI-PRO", "dev@example.com", "pro", FIXED_EPOCH
        )
        prefix, payload_b64, mac_b64 = env.split(".")
        flipped_char = "A" if payload_b64[0] != "A" else "B"
        tampered = f"{prefix}.{flipped_char}{payload_b64[1:]}.{mac_b64}"
        with self.assertRaises(core.EntitlementError):
            core.verify_entitlement_envelope(tampered, TEST_SIGNING_MATERIAL, "LTCLI-PRO", FIXED_EPOCH)

    def test_33_mac_tamper_and_wrong_material_rejected(self) -> None:
        env = core.issue_entitlement_envelope(
            TEST_SIGNING_MATERIAL, "LTCLI-PRO", "dev@example.com", "team", FIXED_EPOCH
        )
        with self.assertRaises(core.EntitlementError):
            core.verify_entitlement_envelope(
                env, "completely-different-signing-material-2026", "LTCLI-PRO", FIXED_EPOCH
            )
        tampered_mac = env[:-1] + ("Z" if env[-1] != "Z" else "Y")
        with self.assertRaises(core.EntitlementError):
            core.verify_entitlement_envelope(tampered_mac, TEST_SIGNING_MATERIAL, "LTCLI-PRO", FIXED_EPOCH)

    def test_34_expired_and_future_entitlements_rejected(self) -> None:
        env = core.issue_entitlement_envelope(
            TEST_SIGNING_MATERIAL, "LTCLI-PRO", "dev@example.com", "pro", FIXED_EPOCH, valid_days=30
        )
        # Before issued_at
        with self.assertRaises(core.EntitlementError):
            core.verify_entitlement_envelope(env, TEST_SIGNING_MATERIAL, "LTCLI-PRO", FIXED_EPOCH - 1)
        # After expires_at
        with self.assertRaises(core.EntitlementError):
            core.verify_entitlement_envelope(
                env, TEST_SIGNING_MATERIAL, "LTCLI-PRO", FIXED_EPOCH + 30 * 86400 + 1
            )

    def test_35_product_code_mismatch_rejected(self) -> None:
        env = core.issue_entitlement_envelope(
            TEST_SIGNING_MATERIAL, "LS-01-KIT", "dev@example.com", "pro", FIXED_EPOCH
        )
        with self.assertRaises(core.EntitlementError):
            core.verify_entitlement_envelope(env, TEST_SIGNING_MATERIAL, "LS-02-KIT", FIXED_EPOCH)

    def test_36_tier_and_feature_gates_enforced(self) -> None:
        env = core.issue_entitlement_envelope(
            TEST_SIGNING_MATERIAL, "LTCLI-PRO", "dev@example.com", "pro", FIXED_EPOCH
        )
        # pro satisfies community and pro, fails team
        claims = core.verify_entitlement_envelope(
            env, TEST_SIGNING_MATERIAL, "LTCLI-PRO", FIXED_EPOCH, required_tier="community"
        )
        self.assertEqual(claims.tier, "pro")
        with self.assertRaises(core.EntitlementError):
            core.verify_entitlement_envelope(
                env, TEST_SIGNING_MATERIAL, "LTCLI-PRO", FIXED_EPOCH, required_tier="team"
            )
        with self.assertRaises(core.EntitlementError):
            core.verify_entitlement_envelope(
                env, TEST_SIGNING_MATERIAL, "LTCLI-PRO", FIXED_EPOCH, required_feature="fleet"
            )

    def test_37_short_signing_material_or_invalid_inputs_rejected(self) -> None:
        with self.assertRaises(core.EntitlementError):
            core.issue_entitlement_envelope("too-short", "LTCLI-PRO", "a@b.com", "pro", FIXED_EPOCH)
        with self.assertRaises(core.EntitlementError):
            core.issue_entitlement_envelope(TEST_SIGNING_MATERIAL, "LTCLI-PRO", "not-an-email", "pro", FIXED_EPOCH)
        with self.assertRaises(core.EntitlementError):
            core.issue_entitlement_envelope(TEST_SIGNING_MATERIAL, "LTCLI-PRO", "a@b.com", "unknown", FIXED_EPOCH)

    def test_38_malformed_envelope_structure_rejected(self) -> None:
        for bad in ("not-an-envelope", "LS2.abc.def", "LS1.only_two_parts"):
            with self.assertRaises(core.EntitlementError):
                core.verify_entitlement_envelope(bad, TEST_SIGNING_MATERIAL, "LTCLI-PRO", FIXED_EPOCH)


class TestReproducibleZipappPackaging(unittest.TestCase):
    """Tests 39-41: Zero-bytecode reproducible zipapp packaging and execution."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_39_zipapp_excludes_pyc_and_pycache(self) -> None:
        src = self.root / "pkg"
        src.mkdir()
        (src / "hello.py").write_text("def run():\n    print('BUNDLE_OK')\n    return 0\n", encoding="utf-8")
        (src / "__pycache__").mkdir()
        (src / "__pycache__" / "hello.cpython-314.pyc").write_bytes(b"stale-pyc")
        (src / "junk.pyc").write_bytes(b"stale")

        out_pyz = self.root / "hello.pyz"
        info = core.build_reproducible_zipapp(src, out_pyz, "hello:run")
        self.assertEqual(info["file_count"], 2)  # hello.py + __main__.py

        with zipfile.ZipFile(out_pyz, "r") as zf:
            names = zf.namelist()
            self.assertEqual(names, ["hello.py", "__main__.py"])
            self.assertFalse(any(n.endswith(".pyc") or "__pycache__" in n for n in names))

    def test_40_zipapp_build_is_byte_for_byte_reproducible(self) -> None:
        src = self.root / "pkg"
        src.mkdir()
        (src / "app.py").write_text("def main():\n    return 0\n", encoding="utf-8")
        out_a = self.root / "a.pyz"
        out_b = self.root / "b.pyz"
        res_a = core.build_reproducible_zipapp(src, out_a, "app:main")
        res_b = core.build_reproducible_zipapp(src, out_b, "app:main")
        self.assertEqual(res_a["sha256_hex"], res_b["sha256_hex"])
        self.assertEqual(out_a.read_bytes(), out_b.read_bytes())

    def test_41_built_zipapp_executes_cleanly_in_subprocess(self) -> None:
        src = self.root / "pkg"
        src.mkdir()
        (src / "cli_demo.py").write_text(
            "def entry():\n    print('ZIPAPP_SUBPROCESS_PASS')\n    return 0\n",
            encoding="utf-8",
        )
        out_pyz = self.root / "demo.pyz"
        core.build_reproducible_zipapp(src, out_pyz, "cli_demo:entry")

        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [sys.executable, "-B", str(out_pyz)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "ZIPAPP_SUBPROCESS_PASS")


class TestSubprocessEndToEndCLI(unittest.TestCase):
    """Tests 42-46: Full subprocess CLI lifecycle, JSON output, and error exit codes."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.script = CODE_DIR / "cli_toolkit_core.py"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_cli(self, *args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-B", str(self.script), *args],
            cwd=str(self.root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_42_end_to_end_init_scan_delta_report_doctor_json(self) -> None:
        cfg_file = self.root / "ltcli.toml"
        db_file = self.root / "state" / "ledger.sqlite3"
        sample_dir = self.root / "sample_project"
        sample_dir.mkdir()
        (sample_dir / "main.py").write_text("print('v1')\n", encoding="utf-8")

        # 1. init
        p_init = self._run_cli("--db", str(db_file), "--format", "json", "init", "--config-out", str(cfg_file))
        self.assertEqual(p_init.returncode, 0, p_init.stderr)
        self.assertTrue(json.loads(p_init.stdout)["ok"])

        # 2. first scan
        p_scan1 = self._run_cli("--config", str(cfg_file), "--format", "json", "scan", str(sample_dir))
        self.assertEqual(p_scan1.returncode, 0, p_scan1.stderr)
        s1 = json.loads(p_scan1.stdout)["data"]
        self.assertEqual(s1["file_count"], 1)
        self.assertEqual(s1["delta"]["added"], ["main.py"])

        # 3. modify + add file -> second scan detects delta
        (sample_dir / "main.py").write_text("print('v2')\n", encoding="utf-8")
        (sample_dir / "notes.md").write_text("# Notes\n", encoding="utf-8")
        p_scan2 = self._run_cli("--config", str(cfg_file), "--format", "json", "scan", str(sample_dir))
        self.assertEqual(p_scan2.returncode, 0, p_scan2.stderr)
        s2 = json.loads(p_scan2.stdout)["data"]
        self.assertEqual(s2["delta"]["added"], ["notes.md"])
        self.assertEqual(s2["delta"]["modified"], ["main.py"])

        # 4. report
        report_file = self.root / "diag.html"
        p_rep = self._run_cli("--config", str(cfg_file), "--format", "json", "report", "--out", str(report_file))
        self.assertEqual(p_rep.returncode, 0, p_rep.stderr)
        self.assertTrue(report_file.exists())
        self.assertIn("<svg", report_file.read_text(encoding="utf-8"))

        # 5. doctor
        p_doc = self._run_cli("--config", str(cfg_file), "--format", "json", "doctor")
        self.assertEqual(p_doc.returncode, 0, p_doc.stderr)
        self.assertTrue(json.loads(p_doc.stdout)["data"]["healthy"])

    def test_43_end_to_end_license_issue_and_verify_subprocess(self) -> None:
        db_file = self.root / "lic.sqlite3"
        env = {"LTCLI_SIGNING_MATERIAL": TEST_SIGNING_MATERIAL}
        p_issue = self._run_cli(
            "--db", str(db_file), "--format", "json",
            "license", "issue",
            "--holder", "founder@laabe.example",
            "--tier", "team",
            "--days", "90",
            "--now-epoch", str(FIXED_EPOCH),
            extra_env=env,
        )
        self.assertEqual(p_issue.returncode, 0, p_issue.stderr)
        envelope = json.loads(p_issue.stdout)["data"]["envelope"]

        p_verify = self._run_cli(
            "--db", str(db_file), "--format", "json",
            "license", "verify",
            "--envelope", envelope,
            "--require-tier", "pro",
            "--require-feature", "bundle",
            "--now-epoch", str(FIXED_EPOCH + 100),
            extra_env=env,
        )
        self.assertEqual(p_verify.returncode, 0, p_verify.stderr)
        self.assertEqual(json.loads(p_verify.stdout)["data"]["tier"], "team")

    def test_44_missing_signing_material_returns_license_exit_code_6(self) -> None:
        p = self._run_cli(
            "--format", "json",
            "license", "verify",
            "--envelope", "LS1.abc.def",
            "--material-env", "LTCLI_UNSET_MATERIAL_VAR",
        )
        self.assertEqual(p.returncode, int(core.ExitCode.LICENSE_ERROR))
        parsed = json.loads(p.stdout)
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["error"]["code"], "LICENSE_ERROR")

    def test_45_invalid_usage_returns_exit_code_2(self) -> None:
        p = self._run_cli("nonexistent-subcommand")
        self.assertEqual(p.returncode, int(core.ExitCode.USAGE_ERROR))

    def test_46_config_inspect_json_includes_provenance(self) -> None:
        p = self._run_cli(
            "--format", "json",
            "config", "inspect",
            extra_env={"LTCLI_MAX_FILE_MB": "128"},
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        payload = json.loads(p.stdout)
        self.assertEqual(payload["data"]["max_file_mb"], 128)
        self.assertEqual(payload["data"]["provenance"]["max_file_mb"], "env:LTCLI_MAX_FILE_MB")
        self.assertEqual(payload["data"]["provenance"]["output_format"], "cli_flag")


if __name__ == "__main__":
    unittest.main()
