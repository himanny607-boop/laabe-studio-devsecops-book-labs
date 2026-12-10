#!/usr/bin/env python3
"""
test_release_qa_engine.py — 28-Test Deterministic Unit-Test Contract Suite.

Companion test suite for:
  "Automated QA & Zero-Defect Release Engineering"
  Laabe Studio Local-First Engineering Series

Run cleanly without generating .pyc / __pycache__ artifacts:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s code_samples -v
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

# Ensure sibling module import works when invoked via unittest discover
sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_qa_engine as qa


def _build_valid_epub(
    target: Path,
    *,
    compress_mimetype: bool = False,
    mimetype_first: bool = True,
    lang: str = "en",
    include_nav: bool = True,
    dangling_href: bool = False,
    broken_xhtml: bool = False,
) -> Path:
    """Create a minimal EPUB 3.0 archive for deterministic testing."""
    container_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">\n'
        '  <rootfiles>\n'
        '    <rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/>\n'
        '  </rootfiles>\n'
        '</container>\n'
    )
    nav_item = (
        '    <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>\n'
        if include_nav
        else ""
    )
    dangling_item = (
        '    <item id="missing" href="missing.xhtml" media-type="application/xhtml+xml"/>\n'
        if dangling_href
        else ""
    )
    opf_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">\n'
        '  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">\n'
        '    <dc:identifier id="uid">urn:uuid:11111111-2222-3333-4444-555555555555</dc:identifier>\n'
        '    <dc:title>Deterministic Test Book</dc:title>\n'
        f'    <dc:language>{lang}</dc:language>\n'
        '  </metadata>\n'
        '  <manifest>\n'
        f'{nav_item}'
        '    <item id="ch1" href="ch1.xhtml" media-type="application/xhtml+xml"/>\n'
        f'{dangling_item}'
        '  </manifest>\n'
        '  <spine>\n'
        '    <itemref idref="ch1"/>\n'
        '  </spine>\n'
        '</package>\n'
    )
    nav_xhtml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops" xml:lang="en">\n'
        '  <head><title>Navigation</title></head>\n'
        '  <body><nav epub:type="toc"><ol><li><a href="ch1.xhtml">Chapter 1</a></li></ol></nav></body>\n'
        '</html>\n'
    )
    ch1_xhtml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en">\n'
        '  <head><title>Chapter 1</title></head>\n'
        '  <body><h1>Zero-Defect Gate</h1><p>Deterministic content.</p></body>\n'
        '</html>\n'
        if not broken_xhtml
        else '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><body><p>Unclosed'
    )

    mime_compression = zipfile.ZIP_DEFLATED if compress_mimetype else zipfile.ZIP_STORED

    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if mimetype_first:
            zf.writestr("mimetype", b"application/epub+zip", compress_type=mime_compression)
            zf.writestr("META-INF/container.xml", container_xml)
        else:
            zf.writestr("META-INF/container.xml", container_xml)
            zf.writestr("mimetype", b"application/epub+zip", compress_type=mime_compression)
        zf.writestr("OEBPS/content.opf", opf_xml)
        if include_nav:
            zf.writestr("OEBPS/nav.xhtml", nav_xhtml)
        zf.writestr("OEBPS/ch1.xhtml", ch1_xhtml)
    return target


class TestReleaseQAEngine(unittest.TestCase):
    """28 deterministic, offline, isolated release engineering unit tests."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="book43_qa_")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_bytecode_hygiene_passes_clean_tree(self) -> None:
        (self.root / "module.py").write_text("x = 1\n", encoding="utf-8")
        findings = qa.audit_bytecode_hygiene(self.root)
        self.assertEqual(findings, [])

    def test_02_bytecode_hygiene_detects_pycache_and_pyc(self) -> None:
        cache = self.root / "__pycache__"
        cache.mkdir()
        (cache / "module.cpython-312.pyc").write_bytes(b"\x00\x01")
        findings = qa.audit_bytecode_hygiene(self.root)
        codes = {f.code for f in findings}
        self.assertIn("PYCACHE_DIR_PRESENT", codes)
        self.assertIn("BYTECODE_FILE_PRESENT", codes)

    def test_03_shannon_entropy_distinguishes_low_and_high_randomness(self) -> None:
        low = qa.shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaa")
        high = qa.shannon_entropy("aB9$kL2mN8pQ4rS7tV1wX5yZ0cF3gH6j")
        self.assertAlmostEqual(low, 0.0)
        self.assertGreater(high, 4.5)

    def test_04_security_scan_catches_aws_and_github_tokens(self) -> None:
        synthetic_aws = "AKIA" + "0123456789ABCDEF"
        synthetic_gh = "ghp_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
        text = f"aws={synthetic_aws}\ngh={synthetic_gh}\n"
        findings = qa.scan_text_security(text, target="config.env")
        codes = {f.code for f in findings}
        self.assertIn("SECRET_AWS_ACCESS_KEY", codes)
        self.assertIn("SECRET_GITHUB_PAT", codes)

    def test_05_security_scan_catches_high_entropy_assignment(self) -> None:
        token = "".join(("9xK4mP7qR2vT", "8wZ1bN5cF3gH", "6jL0sD4y"))
        text = f'api_secret = "{token}"\n'
        findings = qa.scan_text_security(text, target="settings.py")
        codes = {f.code for f in findings}
        self.assertIn("HIGH_ENTROPY_SECRET", codes)

    def test_06_security_scan_catches_posix_and_workstation_host_paths(self) -> None:
        # Construct test probes dynamically so no host path literals exist in test source.
        posix_sample = "/" + "home" + "/dev-sample/project/build.sh"
        mac_sample = "/" + "U" + "sers" + "/sample_dev/Desktop/release"
        text = f"path1={posix_sample}\npath2={mac_sample}\n"
        findings = qa.scan_text_security(text, target="notes.md")
        codes = {f.code for f in findings}
        self.assertIn("HOST_PATH_POSIX_HOME_PATH", codes)
        self.assertIn("HOST_PATH_MACOS_HOST_PATH", codes)

    def test_07_security_scan_catches_forbidden_compliance_terms_case_insensitive(self) -> None:
        text = "Distribution note: do not enable EXCLUSIVE_LOCKIN_PLAN anywhere."
        findings = qa.scan_text_security(
            text,
            target="metadata.md",
            forbidden_terms=("exclusive_lockin_plan",),
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "FORBIDDEN_TERM_DETECTED")

    def test_08_security_scan_passes_clean_documentation_text(self) -> None:
        text = (
            "All artifacts are distributed non-exclusively across global storefronts "
            "using relative paths such as code_samples/release_qa_engine.py.\n"
        )
        findings = qa.scan_text_security(
            text,
            target="README.md",
            forbidden_terms=("exclusive_lockin_plan",),
        )
        self.assertEqual(findings, [])

    def test_09_posix_permissions_pass_strict_0700_0600(self) -> None:
        release_dir = self.root / "rel"
        sub = release_dir / "code_samples"
        sub.mkdir(parents=True)
        f = sub / "tool.py"
        f.write_text("pass\n", encoding="utf-8")
        os.chmod(release_dir, 0o700)
        os.chmod(sub, 0o700)
        os.chmod(f, 0o600)
        self.assertEqual(qa.audit_posix_permissions(release_dir), [])

    def test_10_posix_permissions_fail_on_world_readable_file(self) -> None:
        release_dir = self.root / "rel_bad"
        release_dir.mkdir()
        f = release_dir / "secret.json"
        f.write_text("{}\n", encoding="utf-8")
        os.chmod(release_dir, 0o700)
        os.chmod(f, 0o644)
        findings = qa.audit_posix_permissions(release_dir)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "FILE_MODE_MISMATCH")

    def test_11_posix_permissions_block_symlinks_in_release_tree(self) -> None:
        release_dir = self.root / "rel_sym"
        release_dir.mkdir()
        target = release_dir / "real.txt"
        target.write_text("ok", encoding="utf-8")
        os.symlink(target, release_dir / "link.txt")
        os.chmod(release_dir, 0o700)
        os.chmod(target, 0o600)
        findings = qa.audit_posix_permissions(release_dir)
        codes = {f.code for f in findings}
        self.assertIn("SYMLINK_IN_RELEASE_TREE", codes)

    def test_12_harden_posix_permissions_remediates_tree(self) -> None:
        release_dir = self.root / "rel_fix"
        sub = release_dir / "assets"
        sub.mkdir(parents=True)
        f = sub / "diagram.svg"
        f.write_text("<svg/>", encoding="utf-8")
        os.chmod(release_dir, 0o755)
        os.chmod(sub, 0o755)
        os.chmod(f, 0o644)
        updated = qa.harden_posix_permissions(release_dir)
        self.assertEqual(updated, 3)
        self.assertEqual(qa.audit_posix_permissions(release_dir), [])

    def test_13_sha256_manifest_is_deterministic_and_sorted(self) -> None:
        (self.root / "b.txt").write_text("beta", encoding="utf-8")
        (self.root / "a.txt").write_text("alpha", encoding="utf-8")
        manifest = qa.build_sha256_manifest(self.root)
        self.assertEqual(list(manifest.keys()), ["a.txt", "b.txt"])
        self.assertEqual(len(manifest["a.txt"]["sha256"]), 64)
        self.assertEqual(manifest["a.txt"]["size"], 5)

    def test_14_dual_track_sync_passes_identical_trees(self) -> None:
        p = self.root / "primary"
        m = self.root / "mirror"
        (p / "sub").mkdir(parents=True)
        (m / "sub").mkdir(parents=True)
        (p / "sub" / "book.md").write_text("# Hello\n", encoding="utf-8")
        (m / "sub" / "book.md").write_text("# Hello\n", encoding="utf-8")
        self.assertEqual(qa.verify_dual_track_sync(p, m), [])

    def test_15_dual_track_sync_detects_missing_mirror_file(self) -> None:
        p = self.root / "primary_m"
        m = self.root / "mirror_m"
        p.mkdir()
        m.mkdir()
        (p / "cover.jpg").write_bytes(b"\xff\xd8\xff")
        findings = qa.verify_dual_track_sync(p, m)
        self.assertEqual(findings[0].code, "MIRROR_FILE_MISSING")

    def test_16_dual_track_sync_detects_extra_stray_file(self) -> None:
        p = self.root / "primary_e"
        m = self.root / "mirror_e"
        p.mkdir()
        m.mkdir()
        (m / "stray.tmp").write_text("stale", encoding="utf-8")
        findings = qa.verify_dual_track_sync(p, m)
        self.assertEqual(findings[0].code, "MIRROR_UNEXPECTED_FILE")

    def test_17_dual_track_sync_detects_single_byte_bit_rot(self) -> None:
        p = self.root / "primary_r"
        m = self.root / "mirror_r"
        p.mkdir()
        m.mkdir()
        (p / "archive.bin").write_bytes(b"0123456789abcdef")
        (m / "archive.bin").write_bytes(b"0123456789abcdeX")
        findings = qa.verify_dual_track_sync(p, m)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "DUAL_TRACK_HASH_MISMATCH")

    def test_18_epub_audit_passes_valid_epub3_package(self) -> None:
        epub = _build_valid_epub(self.root / "valid.epub")
        self.assertEqual(qa.audit_epub_package(epub), [])

    def test_19_epub_audit_rejects_compressed_mimetype(self) -> None:
        epub = _build_valid_epub(self.root / "comp_mime.epub", compress_mimetype=True)
        codes = {f.code for f in qa.audit_epub_package(epub)}
        self.assertIn("EPUB_MIMETYPE_COMPRESSED", codes)

    def test_20_epub_audit_rejects_mimetype_not_first(self) -> None:
        epub = _build_valid_epub(self.root / "late_mime.epub", mimetype_first=False)
        codes = {f.code for f in qa.audit_epub_package(epub)}
        self.assertIn("EPUB_MIMETYPE_NOT_FIRST", codes)

    def test_21_epub_audit_rejects_malformed_xhtml_xml(self) -> None:
        epub = _build_valid_epub(self.root / "bad_xml.epub", broken_xhtml=True)
        codes = {f.code for f in qa.audit_epub_package(epub)}
        self.assertIn("EPUB_XML_PARSE_ERROR", codes)

    def test_22_epub_audit_rejects_dangling_manifest_and_missing_nav(self) -> None:
        epub = _build_valid_epub(
            self.root / "bad_manifest.epub", include_nav=False, dangling_href=True
        )
        codes = {f.code for f in qa.audit_epub_package(epub)}
        self.assertIn("EPUB_MISSING_NAV_DOCUMENT", codes)
        self.assertIn("EPUB_DANGLING_MANIFEST_HREF", codes)

    def test_23_epub_audit_enforces_size_budget_and_language(self) -> None:
        epub = _build_valid_epub(self.root / "wrong_lang.epub", lang="fr")
        codes = {
            f.code
            for f in qa.audit_epub_package(epub, max_bytes=100, expected_lang="en")
        }
        self.assertIn("EPUB_SIZE_BUDGET_EXCEEDED", codes)
        self.assertIn("EPUB_LANGUAGE_MISMATCH", codes)

    def test_24_delivery_zip_audit_passes_clean_archive(self) -> None:
        zpath = self.root / "clean.zip"
        with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("README.md", "# Release\n")
            zf.writestr("code_samples/release_qa_engine.py", "pass\n")
        self.assertEqual(qa.audit_delivery_zip(zpath), [])

    def test_25_delivery_zip_audit_blocks_zip_slip_and_symlinks(self) -> None:
        zpath = self.root / "evil.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("../../etc/shadow", "traversal")
            info = zipfile.ZipInfo("evil_link")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "/etc/passwd")
        codes = {f.code for f in qa.audit_delivery_zip(zpath)}
        self.assertIn("ZIP_SLIP_TRAVERSAL", codes)
        self.assertIn("ZIP_SYMLINK_ENTRY", codes)

    def test_26_delivery_zip_audit_blocks_zip_bomb_and_bytecode_residue(self) -> None:
        zpath = self.root / "bomb.zip"
        with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            # 2 MiB of zeros compresses > 500x
            zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
            zf.writestr("code_samples/__pycache__/mod.cpython-312.pyc", b"\x00\x01")
        codes = {f.code for f in qa.audit_delivery_zip(zpath)}
        self.assertIn("ZIP_BOMB_RATIO", codes)
        self.assertIn("ZIP_BYTECODE_RESIDUE", codes)

    def test_27_json_contract_and_golden_regression_gates(self) -> None:
        schema = {
            "type": "object",
            "required": ["verdict", "confidence", "tags"],
            "additionalProperties": False,
            "properties": {
                "verdict": {"type": "string", "enum": ["PASS", "BLOCK"]},
                "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                "tags": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "minLength": 2},
                },
            },
        }
        good_payload = {"verdict": "PASS", "confidence": 0.98, "tags": ["qa", "ci"]}
        self.assertEqual(qa.validate_json_contract(good_payload, schema), [])

        bad_payload = {"verdict": "PASS", "confidence": True, "tags": [], "extra": 1}
        bad_codes = {f.code for f in qa.validate_json_contract(bad_payload, schema)}
        self.assertIn("TYPE_MISMATCH", bad_codes)
        self.assertIn("ARRAY_TOO_SHORT", bad_codes)
        self.assertIn("UNEXPECTED_ADDITIONAL_PROPERTY", bad_codes)

        golden = [
            {
                "id": "case_clean",
                "input": "clean release",
                "must_include": ["PASS"],
                "must_exclude": ["HALLUCINATED_URL"],
            },
            {
                "id": "case_block",
                "input": "leaked key",
                "must_include": ["BLOCK"],
                "must_exclude": ["HALLUCINATED_URL"],
            },
        ]

        def deterministic_runner(prompt: str) -> dict[str, object]:
            if "leaked" in prompt:
                return {"verdict": "BLOCK", "confidence": 0.99, "tags": ["secret"]}
            return {"verdict": "PASS", "confidence": 0.97, "tags": ["verified"]}

        rate, findings = qa.evaluate_golden_regression(
            golden, deterministic_runner, schema=schema, min_pass_rate=1.0
        )
        self.assertEqual(rate, 1.0)
        self.assertEqual(findings, [])

    def test_28_end_to_end_preflight_pipeline_exit_codes_and_json_report(self) -> None:
        primary = self.root / "dist_primary"
        mirror = self.root / "dist_mirror"
        primary.mkdir()
        mirror.mkdir()

        epub_p = _build_valid_epub(primary / "book.epub")
        epub_m = _build_valid_epub(mirror / "book.epub")
        # Ensure byte-identical mirror copy
        epub_m.write_bytes(epub_p.read_bytes())

        (primary / "manuscript.md").write_text("# Clean Release\n", encoding="utf-8")
        (mirror / "manuscript.md").write_text("# Clean Release\n", encoding="utf-8")

        zip_p = primary / "delivery.zip"
        with zipfile.ZipFile(zip_p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("book.epub", epub_p.read_bytes())
            zf.writestr("manuscript.md", "# Clean Release\n")
        (mirror / "delivery.zip").write_bytes(zip_p.read_bytes())

        qa.harden_posix_permissions(primary)
        qa.harden_posix_permissions(mirror)

        code, report = qa.run_preflight_pipeline(
            release_id="book43-v1.0.0",
            generated_at_utc="2026-12-08T00:00:00Z",
            primary_dir=primary,
            mirror_dir=mirror,
            epub_path=epub_p,
            zip_path=zip_p,
            forbidden_terms=("exclusive_lockin_plan",),
        )
        self.assertEqual(code, qa.ReleaseExitCode.PASS)
        self.assertTrue(report.passed)
        parsed = json.loads(report.to_canonical_json())
        self.assertEqual(parsed["release_id"], "book43-v1.0.0")
        self.assertEqual(parsed["error_count"], 0)

        # Mutate mirror to prove INTEGRITY_OR_SYNC_MISMATCH exit code (4)
        (mirror / "manuscript.md").write_text("# Tampered\n", encoding="utf-8")
        os.chmod(mirror / "manuscript.md", 0o600)
        code_fail, report_fail = qa.run_preflight_pipeline(
            release_id="book43-v1.0.0",
            generated_at_utc="2026-12-08T00:00:00Z",
            primary_dir=primary,
            mirror_dir=mirror,
            epub_path=epub_p,
            zip_path=zip_p,
        )
        self.assertEqual(code_fail, qa.ReleaseExitCode.INTEGRITY_OR_SYNC_MISMATCH)
        self.assertFalse(report_fail.passed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
