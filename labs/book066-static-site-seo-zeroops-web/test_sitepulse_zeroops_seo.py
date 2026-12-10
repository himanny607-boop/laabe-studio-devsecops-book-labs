#!/usr/bin/env python3
"""
test_sitepulse_zeroops_seo.py — Comprehensive Zero-Dependency Unit Test Suite.

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s code_samples -v
"""

from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from sitepulse_seo_engine import (
    AuditConfig,
    SitePulseSEOAuditor,
    file_path_to_canonical_url,
    normalize_base_url,
    parse_html_document,
    validate_json_ld_block,
    main as seo_main,
)
from sitemap_link_graph_guard import (
    LinkGraphConfig,
    LinkGraphGuard,
    RedirectRule,
    RobotsPolicy,
    SitemapEntry,
    audit_redirects,
    audit_sitemap_xml,
    compute_pagerank,
    generate_deterministic_sitemaps,
    parse_redirects_file,
    validate_iso8601_timestamp,
    main as guard_main,
)


LONG_COPY = (
    "Static site SEO and zero-ops web engineering eliminate runtime databases, "
    "application server patching, and unpredictable latency spikes by deploying "
    "immutable HTML, CSS, and local-first client scripts directly to global edge "
    "points of presence. Every build artifact is audited deterministically before "
    "release so broken links, malformed structured data, and hidden third-party "
    "trackers never reach production traffic or erode organic crawl efficiency."
)


def make_golden_html(
    *,
    title: str = "Zero-Ops Static Site SEO Engineering Guide",
    description: str = "Production architecture for edge-hosted static sites, deterministic sitemaps, JSON-LD graphs, and zero-third-party privacy audits.",
    canonical: str = "https://example.com/",
    h1: str = "Static Site SEO Architecture",
    body_extra: str = "",
    head_extra: str = "",
    robots: str | None = None,
    lang: str | None = "en",
    include_json_ld: bool = True,
) -> str:
    html_open = f'<html lang="{lang}">' if lang else "<html>"
    robots_tag = f'<meta name="robots" content="{robots}">' if robots else ""
    json_ld = ""
    if include_json_ld:
        schema = {
            "@context": "https://schema.org",
            "@graph": [
                {
                    "@type": "SoftwareApplication",
                    "name": "SitePulse Static Auditor",
                    "applicationCategory": "DeveloperApplication",
                    "operatingSystem": "Cross-Platform",
                },
                {
                    "@type": "BreadcrumbList",
                    "itemListElement": [
                        {"@type": "ListItem", "position": 1, "name": "Home", "item": "https://example.com/"}
                    ],
                },
            ],
        }
        json_ld = f'<script type="application/ld+json">{json.dumps(schema)}</script>'

    return f"""<!DOCTYPE html>
{html_open}
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <meta name="description" content="{description}">
  <link rel="canonical" href="{canonical}">
  {robots_tag}
  <meta property="og:title" content="{title}">
  <meta property="og:description" content="{description}">
  <meta property="og:type" content="website">
  <meta property="og:url" content="{canonical}">
  <meta property="og:image" content="https://example.com/assets/og-card.png">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="{title}">
  <meta name="twitter:description" content="{description}">
  {json_ld}
  {head_extra}
</head>
<body>
  <main id="top">
    <h1>{h1}</h1>
    <h2 id="overview">Overview</h2>
    <p>{LONG_COPY}</p>
    {body_extra}
  </main>
</body>
</html>
"""


class TestSitePulseSEOEngine(unittest.TestCase):
    """Tests for HTML metadata, JSON-LD, Open Graph, privacy auditing, and scoring."""

    def setUp(self) -> None:
        self.auditor = SitePulseSEOAuditor(AuditConfig(base_url="https://example.com"))

    def test_01_golden_page_scores_100_with_zero_findings(self) -> None:
        html = make_golden_html(
            body_extra='<img src="/assets/diagram.svg" alt="Edge architecture diagram" width="1200" height="720">'
        )
        doc, summary = self.auditor.audit_html(html, "https://example.com/", "index.html")
        self.assertEqual(summary.score, 100.0)
        self.assertEqual(summary.findings, [])
        self.assertEqual(doc.html_lang, "en")
        self.assertEqual(doc.charset, "utf-8")
        self.assertGreaterEqual(doc.visible_word_count, 50)
        self.assertIn("overview", doc.element_ids)

    def test_02_missing_and_empty_title_rules(self) -> None:
        html_missing = "<!doctype html><html lang='en'><head><meta charset='utf-8'></head><body><h1>Hi</h1></body></html>"
        _, s1 = self.auditor.audit_html(html_missing, "https://example.com/", "index.html")
        self.assertIn("SEO001", {f.rule_id for f in s1.findings})

        html_empty = make_golden_html(title="   ")
        _, s2 = self.auditor.audit_html(html_empty, "https://example.com/", "index.html")
        self.assertIn("SEO002", {f.rule_id for f in s2.findings})

    def test_03_title_length_boundaries(self) -> None:
        _, s_short = self.auditor.audit_html(make_golden_html(title="Short"), "https://example.com/", "index.html")
        self.assertIn("SEO003", {f.rule_id for f in s_short.findings})

        long_title = "A" * 68
        _, s_long = self.auditor.audit_html(make_golden_html(title=long_title), "https://example.com/", "index.html")
        self.assertIn("SEO004", {f.rule_id for f in s_long.findings})

    def test_04_meta_description_missing_short_and_long(self) -> None:
        html_no_desc = make_golden_html().replace('<meta name="description"', '<meta name="other"')
        _, s1 = self.auditor.audit_html(html_no_desc, "https://example.com/", "index.html")
        self.assertIn("SEO006", {f.rule_id for f in s1.findings})

        _, s2 = self.auditor.audit_html(make_golden_html(description="Too brief."), "https://example.com/", "index.html")
        self.assertIn("SEO007", {f.rule_id for f in s2.findings})

        _, s3 = self.auditor.audit_html(make_golden_html(description="D" * 180), "https://example.com/", "index.html")
        self.assertIn("SEO008", {f.rule_id for f in s3.findings})

    def test_05_cross_page_duplicate_title_and_description(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.html").write_text(make_golden_html(canonical="https://example.com/"), encoding="utf-8")
            (root / "about").mkdir()
            (root / "about" / "index.html").write_text(
                make_golden_html(canonical="https://example.com/about/"), encoding="utf-8"
            )
            report = self.auditor.audit_directory(root)
            site_rules = {f.rule_id for f in report.site_wide_findings}
            self.assertIn("SEO005", site_rules)
            self.assertIn("SEO009", site_rules)
            self.assertFalse(report.passed_gate)

    def test_06_canonical_missing_and_relative_errors(self) -> None:
        html_no_can = make_golden_html().replace('rel="canonical"', 'rel="author"')
        _, s1 = self.auditor.audit_html(html_no_can, "https://example.com/", "index.html")
        self.assertIn("SEO010", {f.rule_id for f in s1.findings})

        _, s2 = self.auditor.audit_html(make_golden_html(canonical="/tools/"), "https://example.com/tools/", "tools/index.html")
        self.assertIn("SEO011", {f.rule_id for f in s2.findings})

    def test_07_canonical_host_mismatch_and_non_self(self) -> None:
        _, s1 = self.auditor.audit_html(
            make_golden_html(canonical="http://other.org/"), "https://example.com/", "index.html"
        )
        self.assertIn("SEO012", {f.rule_id for f in s1.findings})

        _, s2 = self.auditor.audit_html(
            make_golden_html(canonical="https://example.com/primary/"),
            "https://example.com/secondary/",
            "secondary/index.html",
        )
        self.assertIn("SEO013", {f.rule_id for f in s2.findings})

    def test_08_noindex_with_self_canonical_conflict(self) -> None:
        html = make_golden_html(canonical="https://example.com/draft/", robots="noindex, nofollow")
        _, summary = self.auditor.audit_html(html, "https://example.com/draft/", "draft/index.html")
        self.assertTrue(summary.is_noindex)
        self.assertIn("SEO020", {f.rule_id for f in summary.findings})

    def test_09_heading_hierarchy_missing_multiple_and_skip(self) -> None:
        html_no_h1 = make_golden_html().replace("<h1>", "<h2>").replace("</h1>", "</h2>")
        _, s1 = self.auditor.audit_html(html_no_h1, "https://example.com/", "index.html")
        self.assertIn("SEO014", {f.rule_id for f in s1.findings})

        html_two_h1 = make_golden_html(body_extra="<h1>Second Headline</h1>")
        _, s2 = self.auditor.audit_html(html_two_h1, "https://example.com/", "index.html")
        self.assertIn("SEO015", {f.rule_id for f in s2.findings})

        html_skip = make_golden_html(body_extra="<h4>Skipped H3</h4>")
        _, s3 = self.auditor.audit_html(html_skip, "https://example.com/", "index.html")
        self.assertIn("SEO016", {f.rule_id for f in s3.findings})

    def test_10_missing_lang_charset_and_viewport(self) -> None:
        html = make_golden_html(lang=None).replace('<meta charset="utf-8">', "").replace(
            '<meta name="viewport" content="width=device-width, initial-scale=1">', ""
        )
        _, s = self.auditor.audit_html(html, "https://example.com/", "index.html")
        rules = {f.rule_id for f in s.findings}
        self.assertTrue({"SEO017", "SEO018", "SEO019"}.issubset(rules))

    def test_11_json_ld_missing_and_invalid_syntax(self) -> None:
        _, s1 = self.auditor.audit_html(make_golden_html(include_json_ld=False), "https://example.com/", "index.html")
        self.assertIn("SEO021", {f.rule_id for f in s1.findings})

        bad_json = '<script type="application/ld+json">{bad json}</script>'
        _, s2 = self.auditor.audit_html(
            make_golden_html(include_json_ld=False, head_extra=bad_json), "https://example.com/", "index.html"
        )
        self.assertIn("SEO022", {f.rule_id for f in s2.findings})

    def test_12_json_ld_context_type_and_required_schema_fields(self) -> None:
        missing_ctx = json.dumps({"@type": "Article", "headline": "Test"})
        f1 = validate_json_ld_block(missing_ctx, "https://example.com/a/", "a/index.html")
        self.assertIn("SEO023", {f.rule_id for f in f1})
        self.assertIn("SEO024", {f.rule_id for f in f1})

        bad_faq = json.dumps(
            {
                "@context": "https://schema.org",
                "@type": "FAQPage",
                "mainEntity": [{"@type": "Question", "name": "Missing answer?"}],
            }
        )
        f2 = validate_json_ld_block(bad_faq, "https://example.com/faq/", "faq/index.html")
        self.assertIn("SEO024", {f.rule_id for f in f2})

        good_article = json.dumps(
            {
                "@context": "https://schema.org",
                "@type": "Article",
                "headline": "Zero-Ops Static Sites",
                "author": {"@type": "Organization", "name": "Laabe Studio"},
                "datePublished": "2026-10-01",
            }
        )
        self.assertEqual(validate_json_ld_block(good_article, "https://example.com/b/", "b/index.html"), [])

    def test_13_open_graph_and_twitter_cards_validation(self) -> None:
        html = make_golden_html().replace('property="og:type"', 'property="x:type"').replace(
            'content="https://example.com/assets/og-card.png"', 'content="/relative.png"'
        ).replace('name="twitter:card"', 'name="x:card"')
        _, s = self.auditor.audit_html(html, "https://example.com/", "index.html")
        rules = {f.rule_id for f in s.findings}
        self.assertTrue({"SEO025", "SEO026", "SEO027"}.issubset(rules))

    def test_14_image_alt_and_cls_dimensions(self) -> None:
        html = make_golden_html(body_extra='<img src="/assets/hero.png">')
        _, s = self.auditor.audit_html(html, "https://example.com/", "index.html")
        rules = {f.rule_id for f in s.findings}
        self.assertIn("SEO028", rules)
        self.assertIn("SEO029", rules)

    def test_15_thin_content_flagged_for_indexable_only(self) -> None:
        thin_html = make_golden_html().replace(LONG_COPY, "Just five short words here.")
        _, s1 = self.auditor.audit_html(thin_html, "https://example.com/", "index.html")
        self.assertIn("SEO030", {f.rule_id for f in s1.findings})

        thin_noindex = make_golden_html(robots="noindex").replace(LONG_COPY, "Just five short words here.")
        _, s2 = self.auditor.audit_html(thin_noindex, "https://example.com/tmp/", "tmp/index.html")
        self.assertNotIn("SEO030", {f.rule_id for f in s2.findings})

    def test_16_privacy_external_scripts_stylesheets_and_trackers(self) -> None:
        head_extra = (
            '<script src="https://cdn.example-thirdparty.net/lib.js"></script>'
            '<script src="https://www.googletagmanager.com/gtag/js?id=G-12345"></script>'
            '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">'
        )
        _, s = self.auditor.audit_html(make_golden_html(head_extra=head_extra), "https://example.com/", "index.html")
        rules = {f.rule_id for f in s.findings}
        self.assertTrue({"PRV001", "PRV002", "PRV003"}.issubset(rules))

    def test_17_privacy_iframes_hotlinked_media_and_tracking_pixels(self) -> None:
        body_extra = (
            '<iframe src="https://www.youtube.com/embed/abc"></iframe>'
            '<img src="https://cdn.otherhost.io/photo.jpg" alt="Photo" width="400" height="300">'
            '<img src="https://www.facebook.com/tr?id=999" alt="" width="1" height="1">'
        )
        _, s = self.auditor.audit_html(make_golden_html(body_extra=body_extra), "https://example.com/", "index.html")
        rules = {f.rule_id for f in s.findings}
        self.assertTrue({"PRV003", "PRV004", "PRV005"}.issubset(rules))

    def test_18_privacy_tabnabbing_csp_inline_cookie_preconnect_mixed_content(self) -> None:
        auditor_csp = SitePulseSEOAuditor(AuditConfig(base_url="https://example.com", require_csp_meta=True))
        head_extra = (
            '<link rel="preconnect" href="https://fonts.gstatic.com">'
            '<script src="http://example.com/legacy.js"></script>'
        )
        body_extra = (
            '<a href="https://external.org/docs" target="_blank">External Docs</a>'
            '<script>document.cookie = "uid=123; path=/";</script>'
        )
        _, s = auditor_csp.audit_html(
            make_golden_html(head_extra=head_extra, body_extra=body_extra),
            "https://example.com/",
            "index.html",
        )
        rules = {f.rule_id for f in s.findings}
        self.assertTrue({"PRV006", "PRV007", "PRV008", "PRV009", "PRV010"}.issubset(rules))

    def test_19_privacy_noopener_compliant_and_allowlisted_host(self) -> None:
        auditor = SitePulseSEOAuditor(
            AuditConfig(
                base_url="https://example.com",
                allowed_external_hosts=frozenset({"static.example-cdn.com"}),
            )
        )
        html = make_golden_html(
            head_extra='<link rel="stylesheet" href="https://static.example-cdn.com/app.css">',
            body_extra='<a href="https://partner.org/" target="_blank" rel="noopener noreferrer">Partner</a>',
        )
        _, s = auditor.audit_html(html, "https://example.com/", "index.html")
        self.assertEqual(s.findings, [])

    def test_20_url_normalization_and_canonical_mapping(self) -> None:
        self.assertEqual(normalize_base_url("https://example.com/"), "https://example.com")
        with self.assertRaises(ValueError):
            normalize_base_url("ftp://example.com")

        root = Path("/virtual-site")
        self.assertEqual(file_path_to_canonical_url(root, root / "index.html", "https://example.com"), "https://example.com/")
        self.assertEqual(
            file_path_to_canonical_url(root, root / "tools" / "json" / "index.html", "https://example.com/"),
            "https://example.com/tools/json/",
        )
        self.assertEqual(
            file_path_to_canonical_url(root, root / "privacy.html", "https://example.com"),
            "https://example.com/privacy.html",
        )

    def test_21_report_json_and_markdown_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.html").write_text(make_golden_html(), encoding="utf-8")
            report = self.auditor.audit_directory(root)
            self.assertTrue(report.passed_gate)
            parsed_json = json.loads(report.to_json())
            self.assertEqual(parsed_json["overall_score"], 100.0)
            self.assertEqual(parsed_json["pages_audited"], 1)
            md = report.to_markdown()
            self.assertIn("(PASS)", md)
            self.assertIn("https://example.com/", md)

    def test_22_seo_cli_exit_codes_and_file_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site = root / "dist"
            site.mkdir()
            (site / "index.html").write_text(make_golden_html(), encoding="utf-8")
            json_out = root / "seo.json"
            md_out = root / "seo.md"

            rc_pass = seo_main([str(site), "--base-url", "https://example.com", "--json-out", str(json_out), "--md-out", str(md_out)])
            self.assertEqual(rc_pass, 0)
            self.assertTrue(json_out.is_file())
            self.assertTrue(md_out.is_file())

            # Inject tracker error -> gate fails with exit code 1
            (site / "index.html").write_text(
                make_golden_html(head_extra='<script src="https://www.google-analytics.com/analytics.js"></script>'),
                encoding="utf-8",
            )
            rc_fail = seo_main([str(site), "--base-url", "https://example.com"])
            self.assertEqual(rc_fail, 1)

            # Missing directory -> exit code 2
            rc_err = seo_main([str(root / "nonexistent"), "--base-url", "https://example.com"])
            self.assertEqual(rc_err, 2)


class TestSitemapAndRobotsGovernance(unittest.TestCase):
    """Tests for deterministic XML sitemaps, sharding, and RFC 9309 robots.txt."""

    def test_23_deterministic_sitemap_sorting_dedup_and_xml_escaping(self) -> None:
        entries = [
            SitemapEntry("https://example.com/z-tool/", lastmod="2026-09-01"),
            SitemapEntry("https://example.com/a-tool/?x=1&y=2", lastmod="2026-09-02"),
            SitemapEntry("https://example.com/z-tool/", lastmod="2026-10-15"),
        ]
        b1 = generate_deterministic_sitemaps(entries, "https://example.com")
        b2 = generate_deterministic_sitemaps(list(reversed(entries)), "https://example.com")
        self.assertEqual(b1.files["sitemap.xml"], b2.files["sitemap.xml"])
        self.assertFalse(b1.is_indexed)
        self.assertEqual(b1.total_urls, 2)

        root = ET.fromstring(b1.files["sitemap.xml"])
        ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        locs = [el.text for el in root.findall("sm:url/sm:loc", ns)]
        lastmods = [el.text for el in root.findall("sm:url/sm:lastmod", ns)]
        self.assertEqual(locs, ["https://example.com/a-tool/?x=1&y=2", "https://example.com/z-tool/"])
        self.assertEqual(lastmods, ["2026-09-02", "2026-10-15"])

    def test_24_sitemap_sharding_by_url_count(self) -> None:
        entries = [SitemapEntry(f"https://example.com/tools/t{i:02d}/", lastmod="2026-10-01") for i in range(7)]
        bundle = generate_deterministic_sitemaps(
            entries, "https://example.com", max_urls_per_file=3, index_lastmod="2026-10-01"
        )
        self.assertTrue(bundle.is_indexed)
        self.assertEqual(bundle.total_urls, 7)
        self.assertIn("sitemap-index.xml", bundle.files)
        self.assertIn("sitemap-1.xml", bundle.files)
        self.assertIn("sitemap-2.xml", bundle.files)
        self.assertIn("sitemap-3.xml", bundle.files)

        idx_root = ET.fromstring(bundle.files["sitemap-index.xml"])
        ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        shard_locs = [el.text for el in idx_root.findall("sm:sitemap/sm:loc", ns)]
        self.assertEqual(
            shard_locs,
            [
                "https://example.com/sitemap-1.xml",
                "https://example.com/sitemap-2.xml",
                "https://example.com/sitemap-3.xml",
            ],
        )

    def test_25_sitemap_sharding_by_byte_budget(self) -> None:
        entries = [SitemapEntry(f"https://example.com/page-{i:03d}/", lastmod="2026-10-01") for i in range(10)]
        bundle = generate_deterministic_sitemaps(entries, "https://example.com", max_bytes_per_file=450)
        self.assertTrue(bundle.is_indexed)
        for fname, xml_str in bundle.files.items():
            if fname != "sitemap-index.xml":
                self.assertLessEqual(len(xml_str.encode("utf-8")), 450)

    def test_26_iso8601_lastmod_validation(self) -> None:
        self.assertTrue(validate_iso8601_timestamp("2026-10-08"))
        self.assertTrue(validate_iso8601_timestamp("2026-10-08T14:30:00Z"))
        self.assertTrue(validate_iso8601_timestamp("2026-10-08T14:30:00+00:00"))
        self.assertFalse(validate_iso8601_timestamp("2026-13-45"))
        self.assertFalse(validate_iso8601_timestamp("10/08/2026"))

        with self.assertRaises(ValueError):
            generate_deterministic_sitemaps(
                [SitemapEntry("https://example.com/", lastmod="Oct 8, 2026")], "https://example.com"
            )

    def test_27_audit_sitemap_detects_map001_to_map007(self) -> None:
        bad_xml = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/z/</loc><lastmod>bad-date</lastmod></url>
  <url><loc>http://example.com/insecure/</loc></url>
  <url><loc>https://example.com/a/</loc></url>
  <url><loc>https://example.com/a/</loc></url>
  <url><loc>https://example.com/private/secret/</loc></url>
  <url><loc>https://example.com/draft/</loc></url>
</urlset>
"""
        robots = RobotsPolicy.parse("User-agent: *\nDisallow: /private/\nSitemap: https://example.com/sitemap.xml\n")
        findings = audit_sitemap_xml(
            bad_xml,
            robots_policy=robots,
            noindex_urls={"https://example.com/draft/"},
            max_urls=4,
        )
        rules = {f.rule_id for f in findings}
        self.assertTrue({"MAP001", "MAP002", "MAP003", "MAP004", "MAP005", "MAP006", "MAP007"}.issubset(rules))

    def test_28_robots_longest_match_and_allow_tiebreaker(self) -> None:
        policy = RobotsPolicy.parse(
            """
            # Production robots.txt
            User-agent: *
            Disallow: /tools/
            Allow: /tools/public/
            Disallow: /tie/
            Allow: /tie/
            Sitemap: https://example.com/sitemap.xml
            """
        )
        self.assertFalse(policy.is_allowed("/tools/internal/"))
        self.assertTrue(policy.is_allowed("/tools/public/json/"))
        self.assertTrue(policy.is_allowed("/tie/item"))  # RFC 9309: equal length favors Allow
        self.assertTrue(policy.is_allowed("/"))

    def test_29_robots_wildcards_and_end_anchor(self) -> None:
        policy = RobotsPolicy.parse(
            """
            User-agent: *
            Disallow: /*.json$
            Allow: /public/*.json$
            Disallow: /search?*sort=
            """
        )
        self.assertFalse(policy.is_allowed("/data/config.json"))
        self.assertTrue(policy.is_allowed("/data/config.json.html"))
        self.assertTrue(policy.is_allowed("/public/schema.json"))
        self.assertFalse(policy.is_allowed("/search?q=seo&sort=asc"))
        self.assertTrue(policy.is_allowed("/search?q=seo"))

    def test_30_robots_specific_user_agent_precedence(self) -> None:
        policy = RobotsPolicy.parse(
            """
            User-agent: *
            Disallow: /staging/

            User-agent: Googlebot
            Allow: /staging/preview/
            Disallow: /staging/
            """
        )
        self.assertFalse(policy.is_allowed("/staging/preview/", user_agent="*"))
        self.assertTrue(policy.is_allowed("/staging/preview/", user_agent="Googlebot"))
        self.assertFalse(policy.is_allowed("/staging/secret/", user_agent="Googlebot"))

    def test_31_robots_audit_map008_map009_map010(self) -> None:
        bad_robots = RobotsPolicy.parse("Disallow: /orphan\nInvalidLineNoColon\nUser-agent: *\nDisallow: /\n")
        findings = bad_robots.audit()
        rules = {f.rule_id for f in findings}
        self.assertTrue({"MAP008", "MAP009", "MAP010"}.issubset(rules))

    def test_32_redirect_loops_and_multi_hop_chains(self) -> None:
        raw = """
        # Redirect rules
        /old-a /old-b 301
        /old-b /final-c 301
        /loop-1 /loop-2 301
        /loop-2 /loop-1 301
        /clean-old /clean-new 301
        """
        rules = parse_redirects_file(raw)
        self.assertEqual(len(rules), 5)
        findings = audit_redirects(rules)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("LNK008", rule_ids)
        self.assertIn("LNK009", rule_ids)
        self.assertEqual(sum(1 for f in findings if f.rule_id == "LNK008"), 1)


class TestLinkGraphGuard(unittest.TestCase):
    """Tests for directed internal link graph, BFS depth, PageRank, assets, and CLI gate."""

    def _write_site(self, root: Path, pages: dict[str, str], extra_files: dict[str, str] | None = None) -> None:
        for rel, content in pages.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        if extra_files:
            for rel, content in extra_files.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

    def test_33_clean_hub_and_spoke_graph_passes_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(
                        canonical="https://example.com/",
                        body_extra='<nav><a href="/tools/">Developer Tools Hub</a><a href="/docs/">Engineering Docs</a></nav>'
                        '<img src="/assets/logo.svg" alt="Logo" width="120" height="40">',
                    ),
                    "tools/index.html": make_golden_html(
                        title="Developer Tools Hub",
                        canonical="https://example.com/tools/",
                        body_extra='<nav><a href="/">Home</a><a href="/tools/json/">JSON Formatter</a></nav>',
                    ),
                    "tools/json/index.html": make_golden_html(
                        title="Local JSON Formatter",
                        canonical="https://example.com/tools/json/",
                        body_extra='<nav><a href="/tools/">Back to Tools Hub</a><a href="/docs/#overview">Read Docs Overview</a></nav>',
                    ),
                    "docs/index.html": make_golden_html(
                        title="Engineering Documentation",
                        canonical="https://example.com/docs/",
                        body_extra='<nav><a href="/">Home</a><a href="/tools/">Explore Tools</a></nav>',
                    ),
                },
                extra_files={
                    "assets/logo.svg": "<svg xmlns='http://www.w3.org/2000/svg'></svg>",
                    "robots.txt": "User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n",
                },
            )
            guard = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com"))
            bundle = guard.build_sitemaps_for_directory(root, fixed_lastmod="2026-10-01")
            (root / "sitemap.xml").write_text(bundle.files["sitemap.xml"], encoding="utf-8")

            report = guard.audit_site(root)
            self.assertTrue(report.passed_gate, msg=report.to_markdown())
            self.assertEqual(report.score, 100.0)
            self.assertEqual(report.metrics.total_pages, 4)
            self.assertEqual(report.metrics.crawl_depth["https://example.com/"], 0)
            self.assertEqual(report.metrics.crawl_depth["https://example.com/tools/"], 1)
            self.assertEqual(report.metrics.crawl_depth["https://example.com/tools/json/"], 2)
            self.assertAlmostEqual(sum(report.metrics.pagerank.values()), 1.0, places=5)

    def test_34_broken_internal_link_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(
                        body_extra='<a href="/tools/does-not-exist/">Broken Tool</a>'
                    ),
                },
            )
            report = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com")).audit_site(root)
            self.assertIn("LNK001", {f.rule_id for f in report.findings})
            self.assertFalse(report.passed_gate)

    def test_35_broken_intra_and_cross_page_anchor_fragments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(
                        body_extra=(
                            '<a href="#overview">Valid Local Anchor</a>'
                            '<a href="#nonexistent-sec">Broken Local Anchor</a>'
                            '<a href="/docs/#missing-id">Broken Cross Anchor</a>'
                        )
                    ),
                    "docs/index.html": make_golden_html(
                        title="Docs",
                        canonical="https://example.com/docs/",
                        body_extra='<a href="/">Home</a>',
                    ),
                },
            )
            report = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com")).audit_site(root)
            lnk002 = [f for f in report.findings if f.rule_id == "LNK002"]
            self.assertEqual(len(lnk002), 2)

    def test_36_missing_local_static_assets_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(
                        head_extra='<link rel="stylesheet" href="/assets/missing.css"><script src="/assets/missing.js"></script>',
                        body_extra='<img src="/assets/missing.png" alt="Missing" width="100" height="100">',
                    ),
                },
            )
            report = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com")).audit_site(root)
            lnk003 = [f for f in report.findings if f.rule_id == "LNK003"]
            self.assertEqual(len(lnk003), 3)

    def test_37_orphan_unreachable_and_dead_end_pages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(body_extra='<a href="/hub/">Hub Page</a>'),
                    "hub/index.html": make_golden_html(canonical="https://example.com/hub/", body_extra=""),
                    "orphan/index.html": make_golden_html(
                        canonical="https://example.com/orphan/", body_extra='<a href="/">Back Home</a>'
                    ),
                },
            )
            report = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com")).audit_site(root)
            self.assertIn("https://example.com/orphan/", report.metrics.orphan_pages)
            self.assertIn("https://example.com/orphan/", report.metrics.unreachable_pages)
            self.assertIn("https://example.com/hub/", report.metrics.dead_end_pages)
            rules = {f.rule_id for f in report.findings}
            self.assertTrue({"LNK004", "LNK005", "LNK007"}.issubset(rules))

    def test_38_crawl_depth_budget_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(body_extra='<a href="/d1/">Depth 1</a>'),
                    "d1/index.html": make_golden_html(body_extra='<a href="/d2/">Depth 2</a>'),
                    "d2/index.html": make_golden_html(body_extra='<a href="/d3/">Depth 3</a>'),
                    "d3/index.html": make_golden_html(body_extra='<a href="/d4/">Depth 4</a>'),
                    "d4/index.html": make_golden_html(body_extra='<a href="/">Home</a>'),
                },
            )
            guard = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com", max_crawl_depth=3))
            report = guard.audit_site(root)
            self.assertEqual(report.metrics.crawl_depth["https://example.com/d4/"], 4)
            self.assertIn("LNK006", {f.rule_id for f in report.findings})

    def test_39_non_canonical_internal_links_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(
                        body_extra='<a href="/tools/index.html">Tools Explicit</a><a href="/docs">Docs No Slash</a>'
                    ),
                    "tools/index.html": make_golden_html(body_extra='<a href="/">Home</a>'),
                    "docs/index.html": make_golden_html(body_extra='<a href="/">Home</a>'),
                },
            )
            report = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com")).audit_site(root)
            lnk010 = [f for f in report.findings if f.rule_id == "LNK010"]
            self.assertEqual(len(lnk010), 2)

    def test_40_generic_and_empty_anchor_text_respects_aria_label(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(
                        body_extra=(
                            '<a href="/docs/">Click here</a>'
                            '<a href="/docs/"></a>'
                            '<a href="/docs/" aria-label="Open documentation"></a>'
                        )
                    ),
                    "docs/index.html": make_golden_html(body_extra='<a href="/">Return Home</a>'),
                },
            )
            report = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com")).audit_site(root)
            lnk011 = [f for f in report.findings if f.rule_id == "LNK011"]
            self.assertEqual(len(lnk011), 2)

    def test_41_pagerank_convergence_dangling_nodes_and_starvation(self) -> None:
        # Star graph where node 'a' receives all links and 'f' is starved (no inbound links)
        nodes = ["a", "b", "c", "d", "e", "f"]
        adj = {"a": set(), "b": {"a"}, "c": {"a"}, "d": {"a"}, "e": {"a"}, "f": {"a"}}
        pr = compute_pagerank(nodes, adj)
        self.assertAlmostEqual(sum(pr.values()), 1.0, places=6)
        self.assertGreater(pr["a"], pr["b"])
        self.assertEqual(compute_pagerank([], {}), {})

    def test_42_pagerank_starvation_finding_lnk012(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Hub linked by 8 spokes; one deep spoke receives only 1 weak link from a hub with high fan-out
            pages: dict[str, str] = {}
            hub_links = "".join(f'<a href="/p{i}/">Page {i}</a>' for i in range(1, 9))
            pages["index.html"] = make_golden_html(body_extra=hub_links)
            for i in range(1, 9):
                pages[f"p{i}/index.html"] = make_golden_html(body_extra='<a href="/">Home</a>')
            self._write_site(root, pages)
            # High starvation ratio triggers LNK012 deterministically
            guard = LinkGraphGuard(
                LinkGraphConfig(base_url="https://example.com", pagerank_starvation_ratio=0.95)
            )
            report = guard.audit_site(root)
            self.assertIn("LNK012", {f.rule_id for f in report.findings})

    def test_43_build_sitemaps_excludes_noindex_and_robots_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(body_extra='<a href="/public/">Public</a>'),
                    "public/index.html": make_golden_html(body_extra='<a href="/">Home</a>'),
                    "draft/index.html": make_golden_html(robots="noindex", body_extra='<a href="/">Home</a>'),
                    "private/index.html": make_golden_html(body_extra='<a href="/">Home</a>'),
                },
                extra_files={
                    "robots.txt": "User-agent: *\nDisallow: /private/\nSitemap: https://example.com/sitemap.xml\n"
                },
            )
            guard = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com"))
            bundle = guard.build_sitemaps_for_directory(root, fixed_lastmod="2026-10-08")
            xml_text = bundle.files["sitemap.xml"]
            self.assertIn("https://example.com/", xml_text)
            self.assertIn("https://example.com/public/", xml_text)
            self.assertNotIn("https://example.com/draft/", xml_text)
            self.assertNotIn("https://example.com/private/", xml_text)

    def test_44_relative_parent_path_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(body_extra='<a href="./tools/calc/">Calculator</a>'),
                    "tools/calc/index.html": make_golden_html(body_extra='<a href="../../">Back Home</a>'),
                },
            )
            report = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com")).audit_site(root)
            self.assertTrue(report.passed_gate)
            self.assertEqual(report.metrics.total_internal_edges, 2)

    def test_45_redirects_file_integrated_in_site_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {"index.html": make_golden_html()},
                extra_files={"_redirects": "/a /b 301\n/b /a 301\n"},
            )
            report = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com")).audit_site(root)
            self.assertIn("LNK008", {f.rule_id for f in report.findings})
            self.assertFalse(report.passed_gate)

    def test_46_link_graph_report_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(root, {"index.html": make_golden_html()})
            report = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com")).audit_site(root)
            data = json.loads(report.to_json())
            self.assertEqual(data["metrics"]["total_pages"], 1)
            self.assertTrue(data["passed_gate"])
            md = report.to_markdown()
            self.assertIn("Link Graph, Asset & Sitemap Guard Report (PASS)", md)

    def test_47_guard_cli_write_sitemap_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site = root / "dist"
            self._write_site(
                site,
                {
                    "index.html": make_golden_html(body_extra='<a href="/about/">About Us</a>'),
                    "about/index.html": make_golden_html(body_extra='<a href="/">Home Page</a>'),
                },
                extra_files={"robots.txt": "User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n"},
            )
            json_out = root / "graph.json"
            md_out = root / "graph.md"

            rc = guard_main(
                [
                    str(site),
                    "--base-url",
                    "https://example.com",
                    "--write-sitemap",
                    "--fixed-lastmod",
                    "2026-10-08",
                    "--json-out",
                    str(json_out),
                    "--md-out",
                    str(md_out),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue((site / "sitemap.xml").is_file())
            self.assertTrue(json_out.is_file())
            self.assertTrue(md_out.is_file())

            # Add broken link -> exit code 1
            (site / "about" / "index.html").write_text(
                make_golden_html(body_extra='<a href="/404-page/">Broken</a>'), encoding="utf-8"
            )
            rc_fail = guard_main([str(site), "--base-url", "https://example.com"])
            self.assertEqual(rc_fail, 1)

            # Missing directory -> exit code 2
            rc_err = guard_main([str(root / "missing-dir"), "--base-url", "https://example.com"])
            self.assertEqual(rc_err, 2)

    def test_48_isolated_cluster_unreachable_even_with_mutual_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_site(
                root,
                {
                    "index.html": make_golden_html(body_extra='<a href="/docs/">Docs</a>'),
                    "docs/index.html": make_golden_html(body_extra='<a href="/">Home</a>'),
                    # Island A <-> Island B: neither is an orphan (in_degree=1), yet both are unreachable from root!
                    "island-a/index.html": make_golden_html(body_extra='<a href="/island-b/">Island B</a>'),
                    "island-b/index.html": make_golden_html(body_extra='<a href="/island-a/">Island A</a>'),
                },
            )
            report = LinkGraphGuard(LinkGraphConfig(base_url="https://example.com")).audit_site(root)
            self.assertEqual(report.metrics.orphan_pages, [])
            self.assertEqual(
                set(report.metrics.unreachable_pages),
                {"https://example.com/island-a/", "https://example.com/island-b/"},
            )
            self.assertIn("LNK005", {f.rule_id for f in report.findings})


if __name__ == "__main__":
    unittest.main()
