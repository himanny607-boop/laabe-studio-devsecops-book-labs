#!/usr/bin/env python3
"""
sitepulse_seo_engine.py — Zero-Dependency Static Site SEO & Privacy Audit Engine.

Part of Book66: "Static Site SEO & Zero-Ops Web Engineering" (Laabe Studio).
Pure Python 3.11+ standard library. Zero third-party packages.

Capabilities:
  - HTML5 metadata, heading hierarchy, canonical, and image attribute parsing
  - Structured JSON-LD (@context, @type, @graph, SoftwareApplication, Article,
    FAQPage, BreadcrumbList) validation
  - Open Graph & Twitter Card completeness validation
  - Zero-third-party external dependency & privacy/tracker auditing (PRV001-PRV010)
  - Cross-page duplicate title/description detection
  - Deterministic 0-100 health scoring, CI gate evaluation, and JSON/Markdown reports
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


# Known third-party analytics, ad-tech, and session-replay tracking domains.
KNOWN_TRACKER_DOMAINS: frozenset[str] = frozenset(
    {
        "google-analytics.com",
        "www.google-analytics.com",
        "googletagmanager.com",
        "www.googletagmanager.com",
        "doubleclick.net",
        "stats.g.doubleclick.net",
        "connect.facebook.net",
        "www.facebook.com",
        "static.hotjar.com",
        "script.hotjar.com",
        "cdn.segment.com",
        "api.segment.io",
        "cdn.mxpnl.com",
        "www.clarity.ms",
        "bat.bing.com",
        "snap.licdn.com",
        "analytics.tiktok.com",
        "plausible.io",
        "static.cloudflareinsights.com",
    }
)

# Required schema.org properties for key static-site JSON-LD types.
SCHEMA_REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "SoftwareApplication": ("name", "applicationCategory", "operatingSystem"),
    "WebApplication": ("name", "applicationCategory"),
    "Article": ("headline", "author", "datePublished"),
    "BlogPosting": ("headline", "author", "datePublished"),
    "TechArticle": ("headline", "author", "datePublished"),
    "FAQPage": ("mainEntity",),
    "BreadcrumbList": ("itemListElement",),
    "WebSite": ("name", "url"),
    "Organization": ("name", "url"),
}

# Severity weights for deterministic 0-100 health score deductions.
SEVERITY_DEDUCTIONS: dict[str, float] = {
    "ERROR": 6.0,
    "WARNING": 2.0,
    "INFO": 0.5,
}

# Inline script patterns that indicate client-side tracking or cookie mutation.
INLINE_TRACKING_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bdocument\.cookie\s*=", re.IGNORECASE),
    re.compile(r"\bnavigator\.sendBeacon\s*\(", re.IGNORECASE),
    re.compile(r"\bgtag\s*\(\s*['\"]config['\"]", re.IGNORECASE),
    re.compile(r"\bfbq\s*\(\s*['\"]init['\"]", re.IGNORECASE),
)


@dataclass(frozen=True, slots=True)
class AuditFinding:
    """Single deterministic SEO or privacy audit finding."""

    rule_id: str
    severity: str  # "ERROR", "WARNING", "INFO"
    page_url: str
    file_path: str
    message: str
    remediation: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "page_url": self.page_url,
            "file_path": self.file_path,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass(slots=True)
class ParsedImage:
    src: str
    alt: str | None
    width: str | None
    height: str | None


@dataclass(slots=True)
class ParsedLink:
    href: str
    rel: tuple[str, ...]
    target: str | None
    text: str
    aria_label: str | None


@dataclass(slots=True)
class ParsedHTMLDocument:
    """Structured representation of a static HTML page extracted via stdlib HTMLParser."""

    html_lang: str | None = None
    charset: str | None = None
    viewport: str | None = None
    title: str | None = None
    has_title_tag: bool = False
    meta_description: str | None = None
    meta_robots: str | None = None
    csp_meta: str | None = None
    canonical: str | None = None
    headings: list[tuple[int, str]] = field(default_factory=list)
    json_ld_blocks: list[str] = field(default_factory=list)
    og_tags: dict[str, str] = field(default_factory=dict)
    twitter_tags: dict[str, str] = field(default_factory=dict)
    images: list[ParsedImage] = field(default_factory=list)
    scripts_src: list[str] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    stylesheets: list[str] = field(default_factory=list)
    preconnects: list[str] = field(default_factory=list)
    iframes: list[str] = field(default_factory=list)
    media_sources: list[str] = field(default_factory=list)
    anchors: list[ParsedLink] = field(default_factory=list)
    element_ids: set[str] = field(default_factory=set)
    visible_word_count: int = 0


class StaticHTMLInspector(HTMLParser):
    """Zero-dependency HTML5 parser tailored for SEO, structured data, and privacy audits."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.doc = ParsedHTMLDocument()
        self._in_title = False
        self._title_chunks: list[str] = []
        self._in_script = False
        self._script_type = ""
        self._script_chunks: list[str] = []
        self._in_style = False
        self._in_noscript = False
        self._in_body = False
        self._heading_level: int | None = None
        self._heading_chunks: list[str] = []
        self._in_anchor = False
        self._anchor_attrs: dict[str, str | None] = {}
        self._anchor_chunks: list[str] = []
        self._body_text_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map: dict[str, str | None] = {k.lower(): v for k, v in attrs}

        elem_id = attr_map.get("id")
        if elem_id:
            self.doc.element_ids.add(elem_id.strip())

        if t == "html":
            lang = attr_map.get("lang")
            if lang is not None and lang.strip():
                self.doc.html_lang = lang.strip()
        elif t == "body":
            self._in_body = True
        elif t == "title":
            self.doc.has_title_tag = True
            self._in_title = True
            self._title_chunks = []
        elif t == "meta":
            self._handle_meta(attr_map)
        elif t == "link":
            self._handle_link(attr_map)
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._heading_level = int(t[1])
            self._heading_chunks = []
        elif t == "script":
            src = (attr_map.get("src") or "").strip()
            if src:
                self.doc.scripts_src.append(src)
            self._in_script = True
            self._script_type = (attr_map.get("type") or "").strip().lower()
            self._script_chunks = []
        elif t == "style":
            self._in_style = True
        elif t == "noscript":
            self._in_noscript = True
        elif t == "img":
            self.doc.images.append(
                ParsedImage(
                    src=(attr_map.get("src") or "").strip(),
                    alt=attr_map.get("alt"),
                    width=attr_map.get("width"),
                    height=attr_map.get("height"),
                )
            )
        elif t == "iframe":
            src = (attr_map.get("src") or "").strip()
            if src:
                self.doc.iframes.append(src)
        elif t in ("video", "audio", "source"):
            src = (attr_map.get("src") or "").strip()
            if src:
                self.doc.media_sources.append(src)
        elif t == "a":
            self._in_anchor = True
            self._anchor_attrs = attr_map
            self._anchor_chunks = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        t = tag.lower()
        if t == "script":
            self._in_script = False
        elif t == "title":
            self._in_title = False
        elif t == "a":
            self._finalize_anchor()

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "body":
            self._in_body = False
        elif t == "title" and self._in_title:
            self._in_title = False
            self.doc.title = " ".join("".join(self._title_chunks).split())
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6") and self._heading_level is not None:
            text = " ".join("".join(self._heading_chunks).split())
            self.doc.headings.append((self._heading_level, text))
            self._heading_level = None
            self._heading_chunks = []
        elif t == "script" and self._in_script:
            raw = "".join(self._script_chunks).strip()
            if self._script_type == "application/ld+json":
                self.doc.json_ld_blocks.append(raw)
            elif raw:
                self.doc.inline_scripts.append(raw)
            self._in_script = False
            self._script_type = ""
            self._script_chunks = []
        elif t == "style":
            self._in_style = False
        elif t == "noscript":
            self._in_noscript = False
        elif t == "a" and self._in_anchor:
            self._finalize_anchor()

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_chunks.append(data)
        if self._in_script:
            self._script_chunks.append(data)
            return
        if self._in_style or self._in_noscript:
            return
        if self._heading_level is not None:
            self._heading_chunks.append(data)
        if self._in_anchor:
            self._anchor_chunks.append(data)
        if self._in_body:
            self._body_text_chunks.append(data)

    def _finalize_anchor(self) -> None:
        href = (self._anchor_attrs.get("href") or "").strip()
        rel_raw = (self._anchor_attrs.get("rel") or "").strip().lower()
        rel_tokens = tuple(tok for tok in rel_raw.split() if tok)
        target = self._anchor_attrs.get("target")
        aria_label = self._anchor_attrs.get("aria-label")
        text = " ".join("".join(self._anchor_chunks).split())
        self.doc.anchors.append(
            ParsedLink(
                href=href,
                rel=rel_tokens,
                target=target.strip() if target else None,
                text=text,
                aria_label=aria_label.strip() if aria_label else None,
            )
        )
        self._in_anchor = False
        self._anchor_attrs = {}
        self._anchor_chunks = []

    def _handle_meta(self, attrs: dict[str, str | None]) -> None:
        if attrs.get("charset"):
            self.doc.charset = (attrs["charset"] or "").strip().lower()
        http_equiv = (attrs.get("http-equiv") or "").strip().lower()
        content = (attrs.get("content") or "").strip()
        if http_equiv == "content-security-policy" and content:
            self.doc.csp_meta = content
        elif http_equiv == "content-type" and "charset=" in content.lower():
            match = re.search(r"charset=([^\s;]+)", content, re.IGNORECASE)
            if match:
                self.doc.charset = match.group(1).lower()

        name = (attrs.get("name") or "").strip().lower()
        prop = (attrs.get("property") or "").strip().lower()

        if name == "description":
            self.doc.meta_description = content
        elif name == "viewport":
            self.doc.viewport = content
        elif name == "robots":
            self.doc.meta_robots = content.lower()
        elif name.startswith("twitter:"):
            self.doc.twitter_tags[name] = content

        if prop.startswith("og:"):
            self.doc.og_tags[prop] = content
        elif name.startswith("og:") and name not in self.doc.og_tags:
            self.doc.og_tags[name] = content

    def _handle_link(self, attrs: dict[str, str | None]) -> None:
        rel_tokens = set((attrs.get("rel") or "").strip().lower().split())
        href = (attrs.get("href") or "").strip()
        if not href:
            return
        if "canonical" in rel_tokens:
            self.doc.canonical = href
        if "stylesheet" in rel_tokens:
            self.doc.stylesheets.append(href)
        if "preconnect" in rel_tokens or "dns-prefetch" in rel_tokens:
            self.doc.preconnects.append(href)

    def finalize(self) -> ParsedHTMLDocument:
        body_text = " ".join(self._body_text_chunks)
        words = re.findall(r"[A-Za-z0-9]+(?:[-'][A-Za-z0-9]+)*", body_text)
        self.doc.visible_word_count = len(words)
        return self.doc


def parse_html_document(raw_html: str) -> ParsedHTMLDocument:
    """Parse raw HTML5 string into a ParsedHTMLDocument."""
    parser = StaticHTMLInspector()
    parser.feed(raw_html)
    parser.close()
    return parser.finalize()


def normalize_base_url(base_url: str) -> str:
    """Normalize a site's canonical origin URL (strip trailing slash)."""
    parsed = urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid base_url: {base_url!r}")
    path = parsed.path.rstrip("/")
    return f"{parsed.scheme}://{parsed.netloc}{path}"


def file_path_to_canonical_url(site_root: Path, html_file: Path, base_url: str) -> str:
    """Map a local static HTML file path to its clean canonical URL."""
    base = normalize_base_url(base_url)
    rel = html_file.relative_to(site_root).as_posix()
    if rel == "index.html":
        return f"{base}/"
    if rel.endswith("/index.html"):
        prefix = rel[: -len("index.html")]
        return f"{base}/{prefix}"
    return f"{base}/{rel}"


def is_external_url(url: str, allowed_hosts: set[str]) -> tuple[bool, str, str]:
    """Return (is_external, scheme, host) for a resource URL."""
    stripped = url.strip()
    if not stripped or stripped.startswith(("#", "/", "./", "../", "data:", "mailto:", "tel:", "javascript:")):
        return (False, "", "")
    if stripped.startswith("//"):
        parsed = urlparse("https:" + stripped)
        host = (parsed.hostname or "").lower()
        return (host not in allowed_hosts, "https", host)
    parsed = urlparse(stripped)
    if parsed.scheme in ("http", "https"):
        host = (parsed.hostname or "").lower()
        return (host not in allowed_hosts, parsed.scheme.lower(), host)
    return (False, parsed.scheme.lower(), "")


def is_tracker_host(host: str) -> bool:
    """Check whether host matches or is a subdomain of a known tracking domain."""
    h = host.lower().strip(".")
    if h in KNOWN_TRACKER_DOMAINS:
        return True
    return any(h.endswith("." + domain) for domain in KNOWN_TRACKER_DOMAINS)


def validate_json_ld_block(
    raw_block: str,
    page_url: str,
    file_path: str,
) -> list[AuditFinding]:
    """Validate a single JSON-LD script block for syntax, @context, @type, and required fields."""
    findings: list[AuditFinding] = []
    try:
        payload = json.loads(raw_block)
    except json.JSONDecodeError as exc:
        findings.append(
            AuditFinding(
                rule_id="SEO022",
                severity="ERROR",
                page_url=page_url,
                file_path=file_path,
                message=f"Invalid JSON syntax in JSON-LD block: {exc.msg} (line {exc.lineno}).",
                remediation="Fix malformed JSON inside <script type='application/ld+json'>.",
            )
        )
        return findings

    nodes: list[dict[str, Any]] = []
    root_context: Any = None

    if isinstance(payload, dict):
        root_context = payload.get("@context")
        if "@graph" in payload and isinstance(payload["@graph"], list):
            for item in payload["@graph"]:
                if isinstance(item, dict):
                    nodes.append(item)
        else:
            nodes.append(payload)
    elif isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict):
                nodes.append(item)
    else:
        findings.append(
            AuditFinding(
                rule_id="SEO023",
                severity="ERROR",
                page_url=page_url,
                file_path=file_path,
                message="JSON-LD root must be a JSON object or array of objects.",
                remediation="Wrap structured data in a valid schema.org JSON object.",
            )
        )
        return findings

    if not nodes:
        findings.append(
            AuditFinding(
                rule_id="SEO023",
                severity="ERROR",
                page_url=page_url,
                file_path=file_path,
                message="JSON-LD @graph or payload contains no structured entities.",
                remediation="Add at least one typed schema.org entity.",
            )
        )
        return findings

    def _has_schema_org_context(ctx: Any) -> bool:
        if isinstance(ctx, str):
            return "schema.org" in ctx.lower()
        if isinstance(ctx, list):
            return any(isinstance(c, str) and "schema.org" in c.lower() for c in ctx)
        if isinstance(ctx, dict):
            return any("schema.org" in str(v).lower() for v in ctx.values())
        return False

    for idx, node in enumerate(nodes):
        ctx = node.get("@context", root_context)
        if not _has_schema_org_context(ctx):
            findings.append(
                AuditFinding(
                    rule_id="SEO023",
                    severity="ERROR",
                    page_url=page_url,
                    file_path=file_path,
                    message=f"JSON-LD node[{idx}] missing schema.org @context.",
                    remediation='Set "@context": "https://schema.org" at the root or node level.',
                )
            )

        raw_type = node.get("@type")
        if not raw_type:
            findings.append(
                AuditFinding(
                    rule_id="SEO023",
                    severity="ERROR",
                    page_url=page_url,
                    file_path=file_path,
                    message=f"JSON-LD node[{idx}] missing @type declaration.",
                    remediation='Declare "@type" (e.g., SoftwareApplication, Article, FAQPage, BreadcrumbList).',
                )
            )
            continue

        type_names = [raw_type] if isinstance(raw_type, str) else [t for t in raw_type if isinstance(t, str)]
        for tname in type_names:
            req_fields = SCHEMA_REQUIRED_FIELDS.get(tname)
            if not req_fields:
                continue
            missing = [f for f in req_fields if not node.get(f)]
            if missing:
                findings.append(
                    AuditFinding(
                        rule_id="SEO024",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"JSON-LD {tname} missing recommended/required properties: {', '.join(missing)}.",
                        remediation=f"Populate {', '.join(missing)} on the {tname} JSON-LD node.",
                    )
                )

            if tname == "FAQPage" and isinstance(node.get("mainEntity"), list):
                for q_idx, qa in enumerate(node["mainEntity"]):
                    if not isinstance(qa, dict) or not qa.get("name") or not qa.get("acceptedAnswer"):
                        findings.append(
                            AuditFinding(
                                rule_id="SEO024",
                                severity="WARNING",
                                page_url=page_url,
                                file_path=file_path,
                                message=f"JSON-LD FAQPage mainEntity[{q_idx}] missing 'name' or 'acceptedAnswer'.",
                                remediation="Each FAQ Question must include 'name' and 'acceptedAnswer.text'.",
                            )
                        )
            elif tname == "BreadcrumbList" and isinstance(node.get("itemListElement"), list):
                for b_idx, crumb in enumerate(node["itemListElement"]):
                    if not isinstance(crumb, dict) or "position" not in crumb or not crumb.get("name"):
                        findings.append(
                            AuditFinding(
                                rule_id="SEO024",
                                severity="WARNING",
                                page_url=page_url,
                                file_path=file_path,
                                message=f"JSON-LD BreadcrumbList item[{b_idx}] missing 'position' or 'name'.",
                                remediation="Provide sequential integer 'position' and 'name' on each ListItem.",
                            )
                        )

    return findings


@dataclass(slots=True)
class PageAuditSummary:
    """Per-page SEO & privacy audit summary."""

    page_url: str
    file_path: str
    title: str | None
    canonical: str | None
    is_noindex: bool
    word_count: int
    score: float
    findings: list[AuditFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "page_url": self.page_url,
            "file_path": self.file_path,
            "title": self.title,
            "canonical": self.canonical,
            "is_noindex": self.is_noindex,
            "word_count": self.word_count,
            "score": round(self.score, 2),
            "error_count": sum(1 for f in self.findings if f.severity == "ERROR"),
            "warning_count": sum(1 for f in self.findings if f.severity == "WARNING"),
            "info_count": sum(1 for f in self.findings if f.severity == "INFO"),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(slots=True)
class SiteAuditReport:
    """Site-wide aggregated SEO & privacy audit report."""

    base_url: str
    site_root: str
    pages_audited: int
    overall_score: float
    min_score_threshold: float
    passed_gate: bool
    pages: list[PageAuditSummary]
    site_wide_findings: list[AuditFinding]

    @property
    def all_findings(self) -> list[AuditFinding]:
        combined: list[AuditFinding] = []
        for p in self.pages:
            combined.extend(p.findings)
        combined.extend(self.site_wide_findings)
        return combined

    def severity_counts(self) -> dict[str, int]:
        counts = {"ERROR": 0, "WARNING": 0, "INFO": 0}
        for f in self.all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        counts = self.severity_counts()
        return {
            "base_url": self.base_url,
            "site_root": self.site_root,
            "pages_audited": self.pages_audited,
            "overall_score": round(self.overall_score, 2),
            "min_score_threshold": self.min_score_threshold,
            "passed_gate": self.passed_gate,
            "severity_counts": counts,
            "site_wide_findings": [f.to_dict() for f in self.site_wide_findings],
            "pages": [p.to_dict() for p in self.pages],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def to_markdown(self) -> str:
        counts = self.severity_counts()
        status = "PASS" if self.passed_gate else "FAIL"
        lines: list[str] = [
            f"# SitePulse SEO & Privacy Audit Report ({status})",
            "",
            f"- **Base URL:** `{self.base_url}`",
            f"- **Pages Audited:** `{self.pages_audited}`",
            f"- **Overall Health Score:** `{self.overall_score:.2f} / 100.00` (Gate Threshold: `{self.min_score_threshold:.1f}`)",
            f"- **Findings:** `{counts['ERROR']}` Errors, `{counts['WARNING']}` Warnings, `{counts['INFO']}` Info",
            "",
            "## Page Scores",
            "",
            "| Page URL | Score | Words | Errors | Warnings |",
            "| :--- | :---: | :---: | :---: | :---: |",
        ]
        for p in sorted(self.pages, key=lambda x: x.page_url):
            errs = sum(1 for f in p.findings if f.severity == "ERROR")
            warns = sum(1 for f in p.findings if f.severity == "WARNING")
            lines.append(f"| `{p.page_url}` | `{p.score:.1f}` | `{p.word_count}` | `{errs}` | `{warns}` |")

        all_f = self.all_findings
        if all_f:
            lines.extend(["", "## Findings Detail", ""])
            lines.append("| Rule | Severity | Page | Message |")
            lines.append("| :--- | :---: | :--- | :--- |")
            for f in sorted(all_f, key=lambda x: (x.severity, x.rule_id, x.page_url)):
                safe_msg = f.message.replace("|", "\\|")
                lines.append(f"| `{f.rule_id}` | `{f.severity}` | `{f.page_url}` | {safe_msg} |")
        else:
            lines.extend(["", "_Zero findings detected. All SEO and privacy checks passed._"])

        return "\n".join(lines) + "\n"


@dataclass(frozen=True, slots=True)
class AuditConfig:
    """Configuration thresholds for SitePulseSEOAuditor."""

    base_url: str
    min_score: float = 85.0
    fail_on_error: bool = True
    require_json_ld: bool = True
    require_csp_meta: bool = False
    min_title_len: int = 15
    max_title_len: int = 60
    min_desc_len: int = 50
    max_desc_len: int = 160
    min_word_count: int = 50
    allowed_external_hosts: frozenset[str] = frozenset()


class SitePulseSEOAuditor:
    """Zero-dependency static site HTML SEO, structured data, and privacy auditor."""

    def __init__(self, config: AuditConfig) -> None:
        self.config = config
        self.base_url = normalize_base_url(config.base_url)
        parsed_base = urlparse(self.base_url)
        self.primary_host = (parsed_base.hostname or "").lower()
        self.allowed_hosts: set[str] = {self.primary_host} | {
            h.lower() for h in config.allowed_external_hosts
        }

    def audit_html(
        self,
        raw_html: str,
        page_url: str,
        file_path: str,
    ) -> tuple[ParsedHTMLDocument, PageAuditSummary]:
        """Audit a single HTML document string and return parsed data + PageAuditSummary."""
        doc = parse_html_document(raw_html)
        findings: list[AuditFinding] = []
        is_noindex = bool(doc.meta_robots and "noindex" in doc.meta_robots)

        # --- Core HTML5 & Crawlability Metadata (SEO017-SEO020) ---
        if not doc.html_lang:
            findings.append(
                AuditFinding(
                    rule_id="SEO017",
                    severity="WARNING",
                    page_url=page_url,
                    file_path=file_path,
                    message="Missing lang attribute on <html> element.",
                    remediation='Set <html lang="en"> (or appropriate BCP 47 tag).',
                )
            )
        if not doc.charset or doc.charset != "utf-8":
            findings.append(
                AuditFinding(
                    rule_id="SEO018",
                    severity="WARNING",
                    page_url=page_url,
                    file_path=file_path,
                    message=f"Missing or non-UTF-8 charset declaration (found: {doc.charset!r}).",
                    remediation='Add <meta charset="utf-8"> as the first tag in <head>.',
                )
            )
        if not doc.viewport:
            findings.append(
                AuditFinding(
                    rule_id="SEO019",
                    severity="WARNING",
                    page_url=page_url,
                    file_path=file_path,
                    message="Missing mobile viewport meta tag.",
                    remediation='Add <meta name="viewport" content="width=device-width, initial-scale=1">.',
                )
            )

        # --- Title checks (SEO001-SEO004) ---
        if not doc.has_title_tag:
            findings.append(
                AuditFinding(
                    rule_id="SEO001",
                    severity="ERROR",
                    page_url=page_url,
                    file_path=file_path,
                    message="Missing <title> tag.",
                    remediation="Add a unique, descriptive <title> between 15 and 60 characters.",
                )
            )
        elif not doc.title:
            findings.append(
                AuditFinding(
                    rule_id="SEO002",
                    severity="ERROR",
                    page_url=page_url,
                    file_path=file_path,
                    message="Empty <title> tag.",
                    remediation="Provide non-empty page title text.",
                )
            )
        else:
            if len(doc.title) < self.config.min_title_len:
                findings.append(
                    AuditFinding(
                        rule_id="SEO003",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Title too short ({len(doc.title)} chars < {self.config.min_title_len}).",
                        remediation="Expand title with target intent and brand context.",
                    )
                )
            elif len(doc.title) > self.config.max_title_len:
                findings.append(
                    AuditFinding(
                        rule_id="SEO004",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Title exceeds SERP display budget ({len(doc.title)} chars > {self.config.max_title_len}).",
                        remediation="Trim title to <= 60 characters to avoid SERP truncation.",
                    )
                )

        # --- Meta description checks (SEO006-SEO008) ---
        if not doc.meta_description:
            findings.append(
                AuditFinding(
                    rule_id="SEO006",
                    severity="ERROR",
                    page_url=page_url,
                    file_path=file_path,
                    message='Missing <meta name="description"> tag.',
                    remediation="Add a unique meta description between 50 and 160 characters.",
                )
            )
        else:
            desc_len = len(doc.meta_description)
            if desc_len < self.config.min_desc_len:
                findings.append(
                    AuditFinding(
                        rule_id="SEO007",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Meta description too short ({desc_len} chars < {self.config.min_desc_len}).",
                        remediation="Write a compelling summary of at least 50 characters.",
                    )
                )
            elif desc_len > self.config.max_desc_len:
                findings.append(
                    AuditFinding(
                        rule_id="SEO008",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Meta description too long ({desc_len} chars > {self.config.max_desc_len}).",
                        remediation="Keep meta description <= 160 characters.",
                    )
                )

        # --- Canonical URL checks (SEO010-SEO013, SEO020) ---
        if not doc.canonical:
            if not is_noindex:
                findings.append(
                    AuditFinding(
                        rule_id="SEO010",
                        severity="ERROR",
                        page_url=page_url,
                        file_path=file_path,
                        message='Missing <link rel="canonical"> tag.',
                        remediation=f'Add <link rel="canonical" href="{page_url}">.',
                    )
                )
        else:
            parsed_can = urlparse(doc.canonical)
            if parsed_can.scheme not in ("http", "https") or not parsed_can.netloc:
                findings.append(
                    AuditFinding(
                        rule_id="SEO011",
                        severity="ERROR",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Canonical URL is not absolute: {doc.canonical!r}.",
                        remediation="Always use a fully qualified https:// canonical URL.",
                    )
                )
            else:
                if parsed_can.scheme != "https" or (parsed_can.hostname or "").lower() != self.primary_host:
                    findings.append(
                        AuditFinding(
                            rule_id="SEO012",
                            severity="ERROR",
                            page_url=page_url,
                            file_path=file_path,
                            message=(
                                f"Canonical host/scheme mismatch: got {doc.canonical!r}, "
                                f"expected https://{self.primary_host}/..."
                            ),
                            remediation="Align canonical URL to the primary HTTPS origin.",
                        )
                    )
                if doc.canonical != page_url and not is_noindex:
                    findings.append(
                        AuditFinding(
                            rule_id="SEO013",
                            severity="WARNING",
                            page_url=page_url,
                            file_path=file_path,
                            message=f"Non-self canonical: page is {page_url!r} but canonical is {doc.canonical!r}.",
                            remediation="Confirm cross-page canonical consolidation is intentional.",
                        )
                    )
            if is_noindex and doc.canonical == page_url:
                findings.append(
                    AuditFinding(
                        rule_id="SEO020",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message="Contradictory directives: page declares both noindex and self-canonical.",
                        remediation="Remove self-canonical on noindex utility pages or remove noindex.",
                    )
                )

        # --- Heading structure checks (SEO014-SEO016) ---
        h1_count = sum(1 for level, _ in doc.headings if level == 1)
        if h1_count == 0:
            findings.append(
                AuditFinding(
                    rule_id="SEO014",
                    severity="ERROR",
                    page_url=page_url,
                    file_path=file_path,
                    message="Missing <h1> heading.",
                    remediation="Include exactly one top-level <h1> reflecting primary page intent.",
                )
            )
        elif h1_count > 1:
            findings.append(
                AuditFinding(
                    rule_id="SEO015",
                    severity="WARNING",
                    page_url=page_url,
                    file_path=file_path,
                    message=f"Multiple <h1> headings detected ({h1_count}).",
                    remediation="Consolidate to a single <h1> and demote secondary headings to <h2>.",
                )
            )

        prev_level: int | None = None
        for level, _text in doc.headings:
            if prev_level is not None and level > prev_level + 1:
                findings.append(
                    AuditFinding(
                        rule_id="SEO016",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Heading hierarchy jump from <h{prev_level}> directly to <h{level}>.",
                        remediation="Maintain sequential heading levels without skipping levels.",
                    )
                )
                break
            prev_level = level

        # --- JSON-LD Structured Data (SEO021-SEO024) ---
        if not doc.json_ld_blocks:
            if self.config.require_json_ld and not is_noindex:
                findings.append(
                    AuditFinding(
                        rule_id="SEO021",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message='Missing structured data <script type="application/ld+json">.',
                        remediation="Embed schema.org JSON-LD (SoftwareApplication, Article, FAQPage, or BreadcrumbList).",
                    )
                )
        else:
            for block in doc.json_ld_blocks:
                findings.extend(validate_json_ld_block(block, page_url, file_path))

        # --- Open Graph & Twitter Cards (SEO025-SEO027) ---
        required_og = ("og:title", "og:description", "og:type", "og:url")
        missing_og = [k for k in required_og if not doc.og_tags.get(k)]
        if missing_og and not is_noindex:
            findings.append(
                AuditFinding(
                    rule_id="SEO025",
                    severity="WARNING",
                    page_url=page_url,
                    file_path=file_path,
                    message=f"Missing Open Graph tags: {', '.join(missing_og)}.",
                    remediation="Add og:title, og:description, og:type, and og:url meta properties.",
                )
            )
        og_img = doc.og_tags.get("og:image", "")
        if not is_noindex:
            if not og_img:
                findings.append(
                    AuditFinding(
                        rule_id="SEO026",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message="Missing og:image meta property.",
                        remediation="Provide an absolute HTTPS 1200x630 social preview image URL.",
                    )
                )
            else:
                parsed_og_img = urlparse(og_img)
                if parsed_og_img.scheme != "https" or not parsed_og_img.netloc:
                    findings.append(
                        AuditFinding(
                            rule_id="SEO026",
                            severity="WARNING",
                            page_url=page_url,
                            file_path=file_path,
                            message=f"og:image must be an absolute HTTPS URL (got {og_img!r}).",
                            remediation="Convert og:image to a full https:// URL.",
                        )
                    )

        required_tw = ("twitter:card", "twitter:title", "twitter:description")
        missing_tw = [k for k in required_tw if not doc.twitter_tags.get(k)]
        if missing_tw and not is_noindex:
            findings.append(
                AuditFinding(
                    rule_id="SEO027",
                    severity="INFO",
                    page_url=page_url,
                    file_path=file_path,
                    message=f"Missing Twitter Card tags: {', '.join(missing_tw)}.",
                    remediation="Add twitter:card (summary_large_image), twitter:title, and twitter:description.",
                )
            )

        # --- Image SEO & Core Web Vitals CLS (SEO028-SEO029) ---
        for img in doc.images:
            if img.alt is None:
                findings.append(
                    AuditFinding(
                        rule_id="SEO028",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Image missing alt attribute: {img.src!r}.",
                        remediation='Add descriptive alt text (or alt="" for purely decorative images).',
                    )
                )
            if not img.width or not img.height:
                findings.append(
                    AuditFinding(
                        rule_id="SEO029",
                        severity="INFO",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Image missing explicit width/height attributes (CLS risk): {img.src!r}.",
                        remediation="Specify intrinsic width and height attributes on every <img>.",
                    )
                )

        # --- Thin content check (SEO030) ---
        if not is_noindex and doc.visible_word_count < self.config.min_word_count:
            findings.append(
                AuditFinding(
                    rule_id="SEO030",
                    severity="WARNING",
                    page_url=page_url,
                    file_path=file_path,
                    message=f"Thin content detected ({doc.visible_word_count} words < {self.config.min_word_count}).",
                    remediation="Add substantive, intent-matched copy or mark page noindex.",
                )
            )

        # --- Zero-Third-Party Dependency & Privacy Audit (PRV001-PRV010) ---
        self._audit_privacy(doc, page_url, file_path, findings)

        score = self.compute_page_score(findings)
        summary = PageAuditSummary(
            page_url=page_url,
            file_path=file_path,
            title=doc.title,
            canonical=doc.canonical,
            is_noindex=is_noindex,
            word_count=doc.visible_word_count,
            score=score,
            findings=findings,
        )
        return doc, summary

    def _audit_privacy(
        self,
        doc: ParsedHTMLDocument,
        page_url: str,
        file_path: str,
        findings: list[AuditFinding],
    ) -> None:
        # PRV001 & PRV003 & PRV010: External scripts
        for src in doc.scripts_src:
            is_ext, scheme, host = is_external_url(src, self.allowed_hosts)
            if scheme == "http":
                findings.append(
                    AuditFinding(
                        rule_id="PRV010",
                        severity="ERROR",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Insecure http:// script resource (mixed content): {src!r}.",
                        remediation="Self-host over HTTPS or upgrade resource URL.",
                    )
                )
            if is_ext:
                if is_tracker_host(host):
                    findings.append(
                        AuditFinding(
                            rule_id="PRV003",
                            severity="ERROR",
                            page_url=page_url,
                            file_path=file_path,
                            message=f"Third-party tracker script detected: {src!r} (host: {host}).",
                            remediation="Remove third-party analytics/ad-tech scripts to maintain zero-tracking compliance.",
                        )
                    )
                else:
                    findings.append(
                        AuditFinding(
                            rule_id="PRV001",
                            severity="ERROR",
                            page_url=page_url,
                            file_path=file_path,
                            message=f"External third-party script detected: {src!r}.",
                            remediation="Vendor and self-host scripts from the first-party static origin.",
                        )
                    )

        # PRV002 & PRV010: External stylesheets
        for href in doc.stylesheets:
            is_ext, scheme, _host = is_external_url(href, self.allowed_hosts)
            if scheme == "http":
                findings.append(
                    AuditFinding(
                        rule_id="PRV010",
                        severity="ERROR",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Insecure http:// stylesheet detected: {href!r}.",
                        remediation="Self-host CSS assets over HTTPS.",
                    )
                )
            if is_ext:
                findings.append(
                    AuditFinding(
                        rule_id="PRV002",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"External third-party stylesheet detected (e.g., font CDN): {href!r}.",
                        remediation="Self-host CSS and WOFF2 font subsets in /assets/ to eliminate third-party IP leakage.",
                    )
                )

        # PRV004: External iframes
        for src in doc.iframes:
            is_ext, scheme, host = is_external_url(src, self.allowed_hosts)
            if scheme == "http":
                findings.append(
                    AuditFinding(
                        rule_id="PRV010",
                        severity="ERROR",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Insecure http:// iframe detected: {src!r}.",
                        remediation="Use HTTPS or replace iframe with static preview.",
                    )
                )
            if is_ext:
                findings.append(
                    AuditFinding(
                        rule_id="PRV004",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"External third-party <iframe> embed detected: {src!r} (host: {host}).",
                        remediation="Replace third-party iframe embeds with click-to-load facades or local assets.",
                    )
                )

        # PRV005 & PRV003 & PRV010: External images and media
        media_urls = [img.src for img in doc.images if img.src] + list(doc.media_sources)
        for src in media_urls:
            is_ext, scheme, host = is_external_url(src, self.allowed_hosts)
            if scheme == "http":
                findings.append(
                    AuditFinding(
                        rule_id="PRV010",
                        severity="ERROR",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"Insecure http:// media resource detected: {src!r}.",
                        remediation="Self-host media assets under HTTPS.",
                    )
                )
            if is_ext:
                if is_tracker_host(host):
                    findings.append(
                        AuditFinding(
                            rule_id="PRV003",
                            severity="ERROR",
                            page_url=page_url,
                            file_path=file_path,
                            message=f"Tracking pixel or beacon image detected: {src!r}.",
                            remediation="Remove tracking pixels from static markup.",
                        )
                    )
                else:
                    findings.append(
                        AuditFinding(
                            rule_id="PRV005",
                            severity="WARNING",
                            page_url=page_url,
                            file_path=file_path,
                            message=f"External hotlinked media asset detected: {src!r}.",
                            remediation="Bundle images and media locally in the immutable static artifact.",
                        )
                    )

        # PRV006: target="_blank" links without rel="noopener"
        for link in doc.anchors:
            if link.target == "_blank":
                is_ext, _scheme, _host = is_external_url(link.href, self.allowed_hosts)
                if is_ext and "noopener" not in link.rel:
                    findings.append(
                        AuditFinding(
                            rule_id="PRV006",
                            severity="WARNING",
                            page_url=page_url,
                            file_path=file_path,
                            message=f'External link with target="_blank" missing rel="noopener": {link.href!r}.',
                            remediation='Add rel="noopener noreferrer" to external target="_blank" links.',
                        )
                    )

        # PRV007: Optional CSP meta requirement
        if self.config.require_csp_meta and not doc.csp_meta:
            findings.append(
                AuditFinding(
                    rule_id="PRV007",
                    severity="WARNING",
                    page_url=page_url,
                    file_path=file_path,
                    message="Missing Content-Security-Policy meta tag (when require_csp_meta=True).",
                    remediation="Configure strict CSP via edge _headers or <meta http-equiv='Content-Security-Policy'>.",
                )
            )

        # PRV008: Inline tracking or cookie-setting patterns
        for script_body in doc.inline_scripts:
            for pattern in INLINE_TRACKING_PATTERNS:
                if pattern.search(script_body):
                    findings.append(
                        AuditFinding(
                            rule_id="PRV008",
                            severity="ERROR",
                            page_url=page_url,
                            file_path=file_path,
                            message=f"Inline tracking/cookie pattern matched ({pattern.pattern}).",
                            remediation="Eliminate client-side tracking beacons and cookie mutations.",
                        )
                    )
                    break

        # PRV009: External preconnect / dns-prefetch hints
        for href in doc.preconnects:
            is_ext, _scheme, host = is_external_url(href, self.allowed_hosts)
            if is_ext:
                findings.append(
                    AuditFinding(
                        rule_id="PRV009",
                        severity="INFO",
                        page_url=page_url,
                        file_path=file_path,
                        message=f"External preconnect/dns-prefetch hint to third-party host: {host}.",
                        remediation="Remove third-party preconnect hints when all assets are self-hosted.",
                    )
                )

    @staticmethod
    def compute_page_score(findings: list[AuditFinding]) -> float:
        """Compute deterministic 0-100 health score for a single page."""
        penalty = sum(SEVERITY_DEDUCTIONS.get(f.severity, 1.0) for f in findings)
        return max(0.0, round(100.0 - penalty, 2))

    def audit_directory(self, site_root: Path) -> SiteAuditReport:
        """Recursively audit all .html files under site_root and compute site-wide report."""
        root = site_root.resolve()
        html_files = sorted(root.rglob("*.html"))
        pages: list[PageAuditSummary] = []
        title_index: dict[str, list[tuple[str, str]]] = defaultdict(list)
        desc_index: dict[str, list[tuple[str, str]]] = defaultdict(list)

        for html_file in html_files:
            raw_html = html_file.read_text(encoding="utf-8", errors="replace")
            page_url = file_path_to_canonical_url(root, html_file, self.base_url)
            rel_path = html_file.relative_to(root).as_posix()
            doc, summary = self.audit_html(raw_html, page_url, rel_path)
            pages.append(summary)

            if not summary.is_noindex:
                if doc.title:
                    title_index[doc.title.strip().lower()].append((page_url, rel_path))
                if doc.meta_description:
                    desc_index[doc.meta_description.strip().lower()].append((page_url, rel_path))

        # Cross-page duplicate detection (SEO005 & SEO009)
        site_wide_findings: list[AuditFinding] = []
        for _norm_title, entries in sorted(title_index.items()):
            if len(entries) > 1:
                urls = ", ".join(u for u, _ in sorted(entries))
                site_wide_findings.append(
                    AuditFinding(
                        rule_id="SEO005",
                        severity="ERROR",
                        page_url=entries[0][0],
                        file_path=entries[0][1],
                        message=f"Duplicate <title> across {len(entries)} indexable pages: {urls}.",
                        remediation="Assign a unique <title> to every indexable page.",
                    )
                )

        for _norm_desc, entries in sorted(desc_index.items()):
            if len(entries) > 1:
                urls = ", ".join(u for u, _ in sorted(entries))
                site_wide_findings.append(
                    AuditFinding(
                        rule_id="SEO009",
                        severity="WARNING",
                        page_url=entries[0][0],
                        file_path=entries[0][1],
                        message=f"Duplicate meta description across {len(entries)} pages: {urls}.",
                        remediation="Write distinct meta descriptions tailored to each page's intent.",
                    )
                )

        if pages:
            avg_page_score = sum(p.score for p in pages) / len(pages)
            site_penalty = sum(SEVERITY_DEDUCTIONS.get(f.severity, 1.0) for f in site_wide_findings)
            overall_score = max(0.0, round(avg_page_score - site_penalty, 2))
        else:
            overall_score = 0.0

        error_count = sum(1 for p in pages for f in p.findings if f.severity == "ERROR") + sum(
            1 for f in site_wide_findings if f.severity == "ERROR"
        )
        passed_gate = overall_score >= self.config.min_score and (
            not self.config.fail_on_error or error_count == 0
        )

        return SiteAuditReport(
            base_url=self.base_url,
            site_root=str(root),
            pages_audited=len(pages),
            overall_score=overall_score,
            min_score_threshold=self.config.min_score,
            passed_gate=passed_gate,
            pages=pages,
            site_wide_findings=site_wide_findings,
        )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sitepulse_seo_engine.py",
        description="Zero-dependency Static Site SEO, JSON-LD, Open Graph & Privacy CI Auditor.",
    )
    parser.add_argument("site_dir", type=Path, help="Path to built static site output directory (e.g., dist/)")
    parser.add_argument("--base-url", required=True, help="Canonical HTTPS base URL (e.g., https://example.com)")
    parser.add_argument("--min-score", type=float, default=85.0, help="Minimum 0-100 health score to pass CI gate")
    parser.add_argument("--allow-errors", action="store_true", help="Pass CI gate even if ERROR findings exist (score only)")
    parser.add_argument("--no-require-json-ld", action="store_true", help="Do not warn when JSON-LD is omitted")
    parser.add_argument("--require-csp-meta", action="store_true", help="Require CSP meta tag on every page")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON report")
    parser.add_argument("--md-out", type=Path, default=None, help="Optional path to write Markdown report")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    if not args.site_dir.is_dir():
        print(f"Error: site_dir not found: {args.site_dir}", file=sys.stderr)
        return 2

    config = AuditConfig(
        base_url=args.base_url,
        min_score=args.min_score,
        fail_on_error=not args.allow_errors,
        require_json_ld=not args.no_require_json_ld,
        require_csp_meta=args.require_csp_meta,
    )
    auditor = SitePulseSEOAuditor(config)
    report = auditor.audit_directory(args.site_dir)

    if args.json_out:
        args.json_out.write_text(report.to_json(), encoding="utf-8")
    if args.md_out:
        args.md_out.write_text(report.to_markdown(), encoding="utf-8")

    print(report.to_markdown())
    return 0 if report.passed_gate else 1


if __name__ == "__main__":
    raise SystemExit(main())
