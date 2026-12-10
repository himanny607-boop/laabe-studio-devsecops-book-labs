#!/usr/bin/env python3
"""
sitemap_link_graph_guard.py — Deterministic Sitemap Generator, RFC 9309 Robots.txt
Validator, Internal Link Graph Topology Analyzer & Broken-Link CI Gate.

Part of Book66: "Static Site SEO & Zero-Ops Web Engineering" (Laabe Studio).
Pure Python 3.11+ standard library. Zero third-party packages.

Capabilities:
  - Deterministic, lexicographically sorted XML Sitemap & Sitemap Index generator
    with automatic URL-count and byte-size sharding (MAP001-MAP007)
  - RFC 9309 robots.txt parser, longest-match Allow/Disallow matcher, and
    governance auditor (MAP008-MAP010)
  - Static site directed internal link graph builder with relative/absolute path
    and anchor fragment (#id) resolution
  - BFS crawl-depth & reachability analysis, orphan page & dead-end detection,
    and power-iteration PageRank link-equity scoring
  - Missing local asset verification (<img src>, <script src>, <link href>)
  - _redirects loop & multi-hop chain detection (LNK008-LNK009)
  - Deterministic CI Gate exit codes (0 = PASS, 1 = FAIL, 2 = CONFIG ERROR)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urljoin, urlparse
from xml.sax.saxutils import escape as xml_escape

from sitepulse_seo_engine import (
    AuditFinding,
    ParsedHTMLDocument,
    SEVERITY_DEDUCTIONS,
    file_path_to_canonical_url,
    normalize_base_url,
    parse_html_document,
)

SITEMAP_NS = "http://www.sitemaps.org/schemas/sitemap/0.9"
DEFAULT_MAX_URLS_PER_SITEMAP = 50_000
DEFAULT_MAX_BYTES_PER_SITEMAP = 50 * 1024 * 1024  # 50 MiB uncompressed

ISO8601_DATE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$"
)

GENERIC_ANCHOR_TEXTS: frozenset[str] = frozenset(
    {
        "click here",
        "here",
        "read more",
        "more",
        "learn more",
        "link",
        "this link",
    }
)


@dataclass(frozen=True, slots=True)
class SitemapEntry:
    """Single deterministic URL entry for sitemap generation."""

    loc: str
    lastmod: str | None = None
    changefreq: str | None = None
    priority: float | None = None


@dataclass(slots=True)
class GeneratedSitemapBundle:
    """Output bundle containing one or more XML sitemaps and optional index."""

    files: dict[str, str]  # filename -> XML string
    is_indexed: bool
    total_urls: int


def validate_iso8601_timestamp(value: str) -> bool:
    """Validate W3C Datetime / ISO-8601 format used by sitemap <lastmod>."""
    if not ISO8601_DATE_RE.match(value):
        return False
    try:
        if "T" in value:
            normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
            datetime.fromisoformat(normalized)
        else:
            datetime.strptime(value, "%Y-%m-%d")
        return True
    except ValueError:
        return False


def _render_url_element(entry: SitemapEntry) -> str:
    parts = [f"  <url>\n    <loc>{xml_escape(entry.loc)}</loc>"]
    if entry.lastmod:
        parts.append(f"    <lastmod>{xml_escape(entry.lastmod)}</lastmod>")
    if entry.changefreq:
        parts.append(f"    <changefreq>{xml_escape(entry.changefreq)}</changefreq>")
    if entry.priority is not None:
        parts.append(f"    <priority>{entry.priority:.1f}</priority>")
    parts.append("  </url>")
    return "\n".join(parts) + "\n"


def generate_deterministic_sitemaps(
    entries: list[SitemapEntry],
    base_url: str,
    *,
    max_urls_per_file: int = DEFAULT_MAX_URLS_PER_SITEMAP,
    max_bytes_per_file: int = DEFAULT_MAX_BYTES_PER_SITEMAP,
    index_lastmod: str | None = None,
) -> GeneratedSitemapBundle:
    """
    Generate bit-for-bit deterministic XML sitemap(s).

    - Deduplicates entries by loc (keeping latest lastmod deterministically).
    - Sorts lexicographically by loc for reproducible builds.
    - Shards into sitemap-1.xml..sitemap-N.xml + sitemap-index.xml whenever
      entries exceed max_urls_per_file or max_bytes_per_file.
    """
    if max_urls_per_file < 1:
        raise ValueError("max_urls_per_file must be >= 1")
    if max_bytes_per_file < 256:
        raise ValueError("max_bytes_per_file must be >= 256")

    norm_base = normalize_base_url(base_url)
    deduped: dict[str, SitemapEntry] = {}
    for entry in entries:
        if entry.lastmod and not validate_iso8601_timestamp(entry.lastmod):
            raise ValueError(f"Invalid ISO-8601 lastmod timestamp: {entry.lastmod!r}")
        existing = deduped.get(entry.loc)
        if existing is None or ((entry.lastmod or "") > (existing.lastmod or "")):
            deduped[entry.loc] = entry

    sorted_entries = [deduped[k] for k in sorted(deduped.keys())]

    header = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<urlset xmlns="{SITEMAP_NS}">\n'
    )
    footer = "</urlset>\n"
    overhead_bytes = len(header.encode("utf-8")) + len(footer.encode("utf-8"))

    shards: list[list[str]] = []
    current_blocks: list[str] = []
    current_bytes = overhead_bytes

    for entry in sorted_entries:
        block = _render_url_element(entry)
        block_bytes = len(block.encode("utf-8"))
        would_exceed_count = len(current_blocks) >= max_urls_per_file
        would_exceed_bytes = current_blocks and (current_bytes + block_bytes > max_bytes_per_file)
        if would_exceed_count or would_exceed_bytes:
            shards.append(current_blocks)
            current_blocks = []
            current_bytes = overhead_bytes
        current_blocks.append(block)
        current_bytes += block_bytes

    if current_blocks or not shards:
        shards.append(current_blocks)

    if len(shards) == 1:
        xml_content = header + "".join(shards[0]) + footer
        return GeneratedSitemapBundle(
            files={"sitemap.xml": xml_content},
            is_indexed=False,
            total_urls=len(sorted_entries),
        )

    files: dict[str, str] = {}
    index_lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<sitemapindex xmlns="{SITEMAP_NS}">',
    ]
    for idx, blocks in enumerate(shards, start=1):
        fname = f"sitemap-{idx}.xml"
        files[fname] = header + "".join(blocks) + footer
        index_lines.append("  <sitemap>")
        index_lines.append(f"    <loc>{xml_escape(f'{norm_base}/{fname}')}</loc>")
        if index_lastmod:
            index_lines.append(f"    <lastmod>{xml_escape(index_lastmod)}</lastmod>")
        index_lines.append("  </sitemap>")
    index_lines.append("</sitemapindex>")
    files["sitemap-index.xml"] = "\n".join(index_lines) + "\n"

    return GeneratedSitemapBundle(
        files=files,
        is_indexed=True,
        total_urls=len(sorted_entries),
    )


def audit_sitemap_xml(
    raw_xml: str,
    file_path: str = "sitemap.xml",
    *,
    robots_policy: RobotsPolicy | None = None,
    noindex_urls: set[str] | None = None,
    max_urls: int = DEFAULT_MAX_URLS_PER_SITEMAP,
    max_bytes: int = DEFAULT_MAX_BYTES_PER_SITEMAP,
) -> list[AuditFinding]:
    """Validate an existing XML sitemap against MAP001-MAP007 rules."""
    findings: list[AuditFinding] = []
    raw_bytes = len(raw_xml.encode("utf-8"))
    if raw_bytes > max_bytes:
        findings.append(
            AuditFinding(
                rule_id="MAP004",
                severity="ERROR",
                page_url=file_path,
                file_path=file_path,
                message=f"Sitemap uncompressed size ({raw_bytes} bytes) exceeds {max_bytes}-byte protocol limit.",
                remediation="Shard into multiple sitemaps referenced by sitemap-index.xml.",
            )
        )

    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        findings.append(
            AuditFinding(
                rule_id="MAP001",
                severity="ERROR",
                page_url=file_path,
                file_path=file_path,
                message=f"Malformed XML in sitemap: {exc}.",
                remediation="Regenerate sitemap with strict XML escaping.",
            )
        )
        return findings

    ns = {"sm": SITEMAP_NS}
    url_elems = root.findall("sm:url", ns)
    if not url_elems:
        url_elems = root.findall("url")

    if len(url_elems) > max_urls:
        findings.append(
            AuditFinding(
                rule_id="MAP004",
                severity="ERROR",
                page_url=file_path,
                file_path=file_path,
                message=f"Sitemap contains {len(url_elems)} URLs, exceeding the {max_urls} URL cap.",
                remediation="Split URLs across sharded sitemaps with a sitemap-index.xml.",
            )
        )

    locs: list[str] = []
    seen: set[str] = set()
    noindex_set = noindex_urls or set()

    for elem in url_elems:
        loc_el = elem.find("sm:loc", ns)
        if loc_el is None:
            loc_el = elem.find("loc")
        loc = (loc_el.text or "").strip() if loc_el is not None else ""

        parsed = urlparse(loc)
        if not loc or len(loc) > 2048 or parsed.scheme != "https" or not parsed.netloc:
            findings.append(
                AuditFinding(
                    rule_id="MAP001",
                    severity="ERROR",
                    page_url=loc or file_path,
                    file_path=file_path,
                    message=f"Invalid sitemap <loc> (must be HTTPS and <= 2048 chars): {loc!r}.",
                    remediation="Ensure every <loc> is a valid HTTPS canonical URL.",
                )
            )

        if loc in seen:
            findings.append(
                AuditFinding(
                    rule_id="MAP003",
                    severity="ERROR",
                    page_url=loc,
                    file_path=file_path,
                    message=f"Duplicate <loc> entry in sitemap: {loc!r}.",
                    remediation="Deduplicate URLs before serializing sitemap.xml.",
                )
            )
        seen.add(loc)
        locs.append(loc)

        lastmod_el = elem.find("sm:lastmod", ns)
        if lastmod_el is None:
            lastmod_el = elem.find("lastmod")
        if lastmod_el is not None and lastmod_el.text:
            lm = lastmod_el.text.strip()
            if not validate_iso8601_timestamp(lm):
                findings.append(
                    AuditFinding(
                        rule_id="MAP007",
                        severity="WARNING",
                        page_url=loc,
                        file_path=file_path,
                        message=f"Invalid ISO-8601 <lastmod> value {lm!r} for {loc!r}.",
                        remediation="Format <lastmod> as YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ.",
                    )
                )

        if robots_policy is not None and loc:
            path_q = parsed.path or "/"
            if parsed.query:
                path_q = f"{path_q}?{parsed.query}"
            if not robots_policy.is_allowed(path_q, user_agent="*"):
                findings.append(
                    AuditFinding(
                        rule_id="MAP005",
                        severity="ERROR",
                        page_url=loc,
                        file_path=file_path,
                        message=f"Sitemap includes URL blocked by robots.txt: {loc!r}.",
                        remediation="Exclude robots-disallowed URLs from sitemap.xml.",
                    )
                )

        if loc in noindex_set:
            findings.append(
                AuditFinding(
                    rule_id="MAP006",
                    severity="ERROR",
                    page_url=loc,
                    file_path=file_path,
                    message=f"Sitemap includes page marked meta noindex: {loc!r}.",
                    remediation="Filter out noindex pages during sitemap generation.",
                )
            )

    if locs != sorted(locs):
        findings.append(
            AuditFinding(
                rule_id="MAP002",
                severity="WARNING",
                page_url=file_path,
                file_path=file_path,
                message="Sitemap URLs are not lexicographically sorted (non-deterministic build output).",
                remediation="Sort sitemap URLs lexicographically before writing XML.",
            )
        )

    return findings


@dataclass(frozen=True, slots=True)
class RobotsRule:
    """Single Allow/Disallow directive compiled into an RFC 9309 matcher."""

    directive: str  # "allow" or "disallow"
    pattern: str
    regex: re.Pattern[str]
    match_len: int


def _compile_robots_pattern(pattern: str) -> re.Pattern[str]:
    """Compile an RFC 9309 path pattern supporting '*' wildcards and trailing '$'."""
    end_anchor = pattern.endswith("$")
    core = pattern[:-1] if end_anchor else pattern
    parts = [re.escape(chunk) for chunk in core.split("*")]
    regex_str = "^" + ".*".join(parts) + ("$" if end_anchor else "")
    return re.compile(regex_str)


@dataclass(slots=True)
class RobotsPolicy:
    """RFC 9309 compliant robots.txt parser, path matcher, and governance auditor."""

    groups: dict[str, list[RobotsRule]] = field(default_factory=dict)
    sitemaps: list[str] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    @classmethod
    def parse(cls, raw_text: str) -> RobotsPolicy:
        policy = cls()
        active_agents: list[str] = []
        seen_rule_in_block = False

        for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if ":" not in line:
                policy.parse_errors.append(f"Line {lineno}: missing ':' delimiter ({line!r})")
                continue
            key_raw, val_raw = line.split(":", 1)
            key = key_raw.strip().lower()
            val = val_raw.strip()

            if key == "user-agent":
                if not val:
                    policy.parse_errors.append(f"Line {lineno}: empty User-agent value")
                    continue
                if seen_rule_in_block:
                    active_agents = []
                    seen_rule_in_block = False
                agent = val.lower()
                active_agents.append(agent)
                policy.groups.setdefault(agent, [])
            elif key in ("allow", "disallow"):
                if not active_agents:
                    policy.parse_errors.append(f"Line {lineno}: {key} directive before any User-agent")
                    continue
                seen_rule_in_block = True
                if not val:
                    # Empty Disallow means allow all; ignore as empty rule per RFC 9309.
                    continue
                rule = RobotsRule(
                    directive=key,
                    pattern=val,
                    regex=_compile_robots_pattern(val),
                    match_len=len(val),
                )
                for agent in active_agents:
                    policy.groups[agent].append(rule)
            elif key == "sitemap":
                if val:
                    policy.sitemaps.append(val)
            elif key in ("crawl-delay", "host"):
                # Non-standard but tolerated directives.
                continue
            else:
                policy.parse_errors.append(f"Line {lineno}: unknown directive {key!r}")

        return policy

    def _select_rules(self, user_agent: str) -> list[RobotsRule]:
        ua = user_agent.lower().strip()
        # RFC 9309: longest matching user-agent product token wins, falling back to '*'.
        best_agent: str | None = None
        for agent in self.groups:
            if agent == "*":
                continue
            if agent == ua or agent in ua:
                if best_agent is None or len(agent) > len(best_agent):
                    best_agent = agent
        if best_agent is not None:
            return self.groups[best_agent]
        return self.groups.get("*", [])

    def is_allowed(self, path: str, user_agent: str = "*") -> bool:
        """Evaluate RFC 9309 longest-match precedence for path under user_agent."""
        normalized_path = path if path.startswith("/") else "/" + path
        rules = self._select_rules(user_agent)
        best_match: RobotsRule | None = None
        for rule in rules:
            if rule.regex.match(normalized_path):
                if best_match is None:
                    best_match = rule
                elif rule.match_len > best_match.match_len:
                    best_match = rule
                elif rule.match_len == best_match.match_len and rule.directive == "allow":
                    # RFC 9309: equal length tie goes to Allow.
                    best_match = rule
        if best_match is None:
            return True
        return best_match.directive == "allow"

    def audit(self, file_path: str = "robots.txt") -> list[AuditFinding]:
        """Audit parsed robots.txt against MAP008-MAP010 governance rules."""
        findings: list[AuditFinding] = []
        if not self.groups or self.parse_errors:
            msg = "; ".join(self.parse_errors) if self.parse_errors else "No User-agent group found in robots.txt."
            findings.append(
                AuditFinding(
                    rule_id="MAP008",
                    severity="ERROR",
                    page_url="/robots.txt",
                    file_path=file_path,
                    message=f"robots.txt syntax/structure issue: {msg}",
                    remediation="Ensure valid User-agent and Allow/Disallow groups per RFC 9309.",
                )
            )
        if not self.is_allowed("/", user_agent="*"):
            findings.append(
                AuditFinding(
                    rule_id="MAP009",
                    severity="ERROR",
                    page_url="/robots.txt",
                    file_path=file_path,
                    message="robots.txt blocks root '/' for User-agent: * (de-indexing hazard).",
                    remediation="Never deploy 'Disallow: /' to production edge environments.",
                )
            )
        if not self.sitemaps:
            findings.append(
                AuditFinding(
                    rule_id="MAP010",
                    severity="WARNING",
                    page_url="/robots.txt",
                    file_path=file_path,
                    message="robots.txt is missing a Sitemap: directive.",
                    remediation="Declare 'Sitemap: https://your-domain/sitemap.xml' in robots.txt.",
                )
            )
        return findings


@dataclass(frozen=True, slots=True)
class RedirectRule:
    source: str
    target: str
    status: int = 301


def parse_redirects_file(raw_text: str) -> list[RedirectRule]:
    """Parse Cloudflare Pages / Netlify style _redirects rules."""
    rules: list[RedirectRule] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        src, dst = parts[0], parts[1]
        status = 301
        if len(parts) >= 3 and parts[2].isdigit():
            status = int(parts[2])
        rules.append(RedirectRule(source=src, target=dst, status=status))
    return rules


def audit_redirects(rules: list[RedirectRule], file_path: str = "_redirects") -> list[AuditFinding]:
    """Detect redirect loops (LNK008) and multi-hop redirect chains > 1 hop (LNK009)."""
    findings: list[AuditFinding] = []
    edge_map: dict[str, str] = {}
    for r in rules:
        # Only analyze deterministic non-splat exact redirects for cycles/chains
        if "*" not in r.source and ":" not in r.source:
            edge_map[r.source] = r.target

    reported_loops: set[tuple[str, ...]] = set()
    for src in sorted(edge_map.keys()):
        visited: list[str] = [src]
        visited_set: set[str] = {src}
        curr = edge_map[src]
        hops = 1
        while True:
            if curr in visited_set:
                cycle_start = visited.index(curr)
                cycle = tuple(sorted(visited[cycle_start:]))
                if cycle not in reported_loops:
                    reported_loops.add(cycle)
                    chain_display = " -> ".join(visited[cycle_start:] + [curr])
                    findings.append(
                        AuditFinding(
                            rule_id="LNK008",
                            severity="ERROR",
                            page_url=src,
                            file_path=file_path,
                            message=f"Redirect loop detected: {chain_display}.",
                            remediation="Break the cycle so every redirect terminates at a canonical 200 URL.",
                        )
                    )
                break
            if curr not in edge_map:
                if hops > 1:
                    chain_display = " -> ".join(visited + [curr])
                    findings.append(
                        AuditFinding(
                            rule_id="LNK009",
                            severity="WARNING",
                            page_url=src,
                            file_path=file_path,
                            message=f"Multi-hop redirect chain ({hops} hops): {chain_display}.",
                            remediation=f"Point {src!r} directly to final target {curr!r} (1 hop max).",
                        )
                    )
                break
            visited.append(curr)
            visited_set.add(curr)
            curr = edge_map[curr]
            hops += 1

    return findings


@dataclass(slots=True)
class LinkGraphMetrics:
    """Topological metrics for a static site internal link graph."""

    total_pages: int
    total_internal_edges: int
    root_url: str
    in_degree: dict[str, int]
    out_degree: dict[str, int]
    crawl_depth: dict[str, int]  # reachable pages only
    orphan_pages: list[str]
    unreachable_pages: list[str]
    dead_end_pages: list[str]
    pagerank: dict[str, float]


@dataclass(slots=True)
class LinkGraphReport:
    """Complete link graph, asset integrity, and sitemap/robots CI gate report."""

    base_url: str
    site_root: str
    metrics: LinkGraphMetrics
    findings: list[AuditFinding]
    score: float
    min_score_threshold: float
    passed_gate: bool

    def severity_counts(self) -> dict[str, int]:
        counts = {"ERROR": 0, "WARNING": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_url": self.base_url,
            "site_root": self.site_root,
            "score": round(self.score, 2),
            "min_score_threshold": self.min_score_threshold,
            "passed_gate": self.passed_gate,
            "severity_counts": self.severity_counts(),
            "metrics": {
                "total_pages": self.metrics.total_pages,
                "total_internal_edges": self.metrics.total_internal_edges,
                "root_url": self.metrics.root_url,
                "orphan_pages": self.metrics.orphan_pages,
                "unreachable_pages": self.metrics.unreachable_pages,
                "dead_end_pages": self.metrics.dead_end_pages,
                "crawl_depth": self.metrics.crawl_depth,
                "in_degree": self.metrics.in_degree,
                "out_degree": self.metrics.out_degree,
                "pagerank": {k: round(v, 6) for k, v in sorted(self.metrics.pagerank.items())},
            },
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def to_markdown(self) -> str:
        status = "PASS" if self.passed_gate else "FAIL"
        counts = self.severity_counts()
        lines = [
            f"# Link Graph, Asset & Sitemap Guard Report ({status})",
            "",
            f"- **Base URL:** `{self.base_url}`",
            f"- **Pages Indexed in Graph:** `{self.metrics.total_pages}`",
            f"- **Internal Directed Edges:** `{self.metrics.total_internal_edges}`",
            f"- **Orphan Pages:** `{len(self.metrics.orphan_pages)}` | **Unreachable Pages:** `{len(self.metrics.unreachable_pages)}`",
            f"- **Integrity Score:** `{self.score:.2f} / 100.00` (Gate: `{self.min_score_threshold:.1f}`)",
            f"- **Findings:** `{counts['ERROR']}` Errors, `{counts['WARNING']}` Warnings, `{counts['INFO']}` Info",
            "",
            "## Topology Summary",
            "",
            "| Page URL | Depth | In-Degree | Out-Degree | PageRank |",
            "| :--- | :---: | :---: | :---: | :---: |",
        ]
        for url in sorted(self.metrics.pagerank.keys()):
            depth = str(self.metrics.crawl_depth[url]) if url in self.metrics.crawl_depth else "UNREACHABLE"
            lines.append(
                f"| `{url}` | `{depth}` | `{self.metrics.in_degree.get(url, 0)}` | "
                f"`{self.metrics.out_degree.get(url, 0)}` | `{self.metrics.pagerank[url]:.4f}` |"
            )

        if self.findings:
            lines.extend(["", "## Findings", "", "| Rule | Severity | Page | Message |", "| :--- | :---: | :--- | :--- |"])
            for f in sorted(self.findings, key=lambda x: (x.severity, x.rule_id, x.page_url)):
                safe = f.message.replace("|", "\\|")
                lines.append(f"| `{f.rule_id}` | `{f.severity}` | `{f.page_url}` | {safe} |")
        return "\n".join(lines) + "\n"


def compute_pagerank(
    nodes: list[str],
    adjacency: dict[str, set[str]],
    *,
    damping: float = 0.85,
    max_iter: int = 100,
    tol: float = 1e-8,
) -> dict[str, float]:
    """Compute deterministic iterative PageRank over an internal link graph."""
    n = len(nodes)
    if n == 0:
        return {}
    sorted_nodes = sorted(nodes)
    ranks: dict[str, float] = {u: 1.0 / n for u in sorted_nodes}
    base_rank = (1.0 - damping) / n

    for _ in range(max_iter):
        next_ranks: dict[str, float] = {u: base_rank for u in sorted_nodes}
        dangling_sum = sum(ranks[u] for u in sorted_nodes if not adjacency.get(u))
        dangling_contrib = damping * dangling_sum / n

        for u in sorted_nodes:
            next_ranks[u] += dangling_contrib

        for u in sorted_nodes:
            neighbors = adjacency.get(u)
            if neighbors:
                share = damping * ranks[u] / len(neighbors)
                for v in neighbors:
                    if v in next_ranks:
                        next_ranks[v] += share

        delta = sum(abs(next_ranks[u] - ranks[u]) for u in sorted_nodes)
        ranks = next_ranks
        if delta < tol:
            break

    return ranks


@dataclass(frozen=True, slots=True)
class LinkGraphConfig:
    """Configuration thresholds for LinkGraphGuard."""

    base_url: str
    max_crawl_depth: int = 3
    min_score: float = 85.0
    fail_on_error: bool = True
    check_generic_anchors: bool = True
    check_pagerank_starvation: bool = True
    pagerank_starvation_ratio: float = 0.25  # alert if min PR < ratio * uniform (1/N)


class LinkGraphGuard:
    """Static site internal link graph, asset integrity, and sitemap/robots CI gate."""

    def __init__(self, config: LinkGraphConfig) -> None:
        self.config = config
        self.base_url = normalize_base_url(config.base_url)
        parsed = urlparse(self.base_url)
        self.primary_host = (parsed.hostname or "").lower()
        self.root_url = f"{self.base_url}/"

    def _resolve_local_file(self, site_root: Path, url_path: str) -> Path | None:
        """Resolve a URL path (e.g., /tools/json/ or /assets/app.js) to a local file in site_root."""
        decoded = unquote(url_path)
        rel = decoded.lstrip("/")
        if not rel:
            candidate = site_root / "index.html"
            return candidate if candidate.is_file() else None

        direct = (site_root / rel).resolve()
        try:
            direct.relative_to(site_root)
        except ValueError:
            return None

        if direct.is_file():
            return direct
        if direct.is_dir():
            idx = direct / "index.html"
            if idx.is_file():
                return idx
        # Clean URL fallback: /about -> /about.html or /about/index.html
        if not rel.endswith(".html") and not rel.endswith("/"):
            html_candidate = (site_root / f"{rel}.html").resolve()
            if html_candidate.is_file():
                return html_candidate
            dir_idx = (site_root / rel / "index.html").resolve()
            if dir_idx.is_file():
                return dir_idx
        return None

    def audit_site(self, site_root: Path) -> LinkGraphReport:
        """Analyze internal link graph, assets, anchors, redirects, robots.txt, and sitemap.xml."""
        root = site_root.resolve()
        html_files = sorted(root.rglob("*.html"))

        docs_by_url: dict[str, ParsedHTMLDocument] = {}
        file_by_url: dict[str, Path] = {}
        url_by_file: dict[Path, str] = {}
        noindex_urls: set[str] = set()

        for hf in html_files:
            raw = hf.read_text(encoding="utf-8", errors="replace")
            doc = parse_html_document(raw)
            can_url = file_path_to_canonical_url(root, hf, self.base_url)
            docs_by_url[can_url] = doc
            file_by_url[can_url] = hf
            url_by_file[hf.resolve()] = can_url
            if doc.meta_robots and "noindex" in doc.meta_robots:
                noindex_urls.add(can_url)

        adjacency: dict[str, set[str]] = {u: set() for u in docs_by_url}
        in_degree: dict[str, int] = {u: 0 for u in docs_by_url}
        findings: list[AuditFinding] = []

        for page_url in sorted(docs_by_url.keys()):
            doc = docs_by_url[page_url]
            rel_file = file_by_url[page_url].relative_to(root).as_posix()

            # 1. Verify local static assets (LNK003): <img>, <script src>, <link rel="stylesheet">
            asset_refs = (
                [img.src for img in doc.images if img.src]
                + list(doc.scripts_src)
                + list(doc.stylesheets)
            )
            for asset in asset_refs:
                if asset.startswith(("data:", "http://", "https://", "//", "blob:")):
                    parsed_a = urlparse("https:" + asset if asset.startswith("//") else asset)
                    if (parsed_a.hostname or "").lower() != self.primary_host:
                        continue
                    resolved_url = f"{self.base_url}{parsed_a.path}"
                else:
                    resolved_url = urljoin(page_url, asset)
                parsed_asset = urlparse(resolved_url)
                if (parsed_asset.hostname or "").lower() != self.primary_host:
                    continue
                target_file = self._resolve_local_file(root, parsed_asset.path)
                if target_file is None:
                    findings.append(
                        AuditFinding(
                            rule_id="LNK003",
                            severity="ERROR",
                            page_url=page_url,
                            file_path=rel_file,
                            message=f"Missing local static asset referenced by page: {asset!r}.",
                            remediation="Bundle the referenced asset into the build output or fix the path.",
                        )
                    )

            # 2. Verify internal links, fragments, canonical link hygiene, and anchor text
            for anchor in doc.anchors:
                href = anchor.href
                if not href or href.startswith(("mailto:", "tel:", "javascript:")):
                    continue

                if self.config.check_generic_anchors:
                    lower_text = anchor.text.strip().lower()
                    if (not lower_text and not anchor.aria_label) or lower_text in GENERIC_ANCHOR_TEXTS:
                        findings.append(
                            AuditFinding(
                                rule_id="LNK011",
                                severity="INFO",
                                page_url=page_url,
                                file_path=rel_file,
                                message=f"Empty or generic anchor text ({anchor.text!r}) for href {href!r}.",
                                remediation="Use descriptive, intent-rich anchor text or an explicit aria-label.",
                            )
                        )

                # Intra-page fragment only (#section)
                if href.startswith("#"):
                    frag = unquote(href[1:])
                    if frag and frag not in doc.element_ids:
                        findings.append(
                            AuditFinding(
                                rule_id="LNK002",
                                severity="ERROR",
                                page_url=page_url,
                                file_path=rel_file,
                                message=f"Broken intra-page anchor fragment: {href!r} (id not found).",
                                remediation=f'Add id="{frag}" to the target section or correct the fragment.',
                            )
                        )
                    continue

                resolved_full = urljoin(page_url, href)
                parsed_link = urlparse(resolved_full)
                if parsed_link.scheme not in ("http", "https"):
                    continue
                if (parsed_link.hostname or "").lower() != self.primary_host:
                    continue

                # Check non-canonical internal link hygiene (LNK010)
                if parsed_link.path.endswith("/index.html") or parsed_link.path == "/index.html":
                    findings.append(
                        AuditFinding(
                            rule_id="LNK010",
                            severity="WARNING",
                            page_url=page_url,
                            file_path=rel_file,
                            message=f"Non-canonical internal link uses explicit index.html: {href!r}.",
                            remediation="Link to the clean directory route (e.g., '/tools/' instead of '/tools/index.html').",
                        )
                    )

                target_file = self._resolve_local_file(root, parsed_link.path)
                if target_file is None:
                    findings.append(
                        AuditFinding(
                            rule_id="LNK001",
                            severity="ERROR",
                            page_url=page_url,
                            file_path=rel_file,
                            message=f"Broken internal link: {href!r} (resolved path {parsed_link.path!r} not found).",
                            remediation="Repair target URL, restore missing page, or add a 301 redirect rule.",
                        )
                    )
                    continue

                target_url = url_by_file.get(target_file.resolve())
                if target_url:
                    # Check trailing slash consistency when linking to directory-backed canonical URLs
                    expected_path = urlparse(target_url).path
                    if expected_path.endswith("/") and not parsed_link.path.endswith("/") and not parsed_link.path.endswith("index.html"):
                        findings.append(
                            AuditFinding(
                                rule_id="LNK010",
                                severity="WARNING",
                                page_url=page_url,
                                file_path=rel_file,
                                message=f"Non-canonical internal link missing trailing slash: {href!r} -> expected {expected_path!r}.",
                                remediation="Normalize internal hrefs to match canonical trailing-slash convention.",
                            )
                        )

                    if target_url != page_url:
                        adjacency[page_url].add(target_url)

                    # Cross-page fragment check (LNK002)
                    if parsed_link.fragment:
                        frag = unquote(parsed_link.fragment)
                        target_doc = docs_by_url[target_url]
                        if frag not in target_doc.element_ids:
                            findings.append(
                                AuditFinding(
                                    rule_id="LNK002",
                                    severity="ERROR",
                                    page_url=page_url,
                                    file_path=rel_file,
                                    message=f"Broken cross-page anchor fragment: {href!r} (missing id={frag!r} in {target_url}).",
                                    remediation=f"Add id={frag!r} to {target_url} or update link fragment.",
                                )
                            )

        # Compute degrees
        total_edges = 0
        out_degree: dict[str, int] = {}
        for src, targets in adjacency.items():
            out_degree[src] = len(targets)
            total_edges += len(targets)
            for dst in targets:
                in_degree[dst] = in_degree.get(dst, 0) + 1

        # BFS crawl depth from homepage root
        crawl_depth: dict[str, int] = {}
        if self.root_url in docs_by_url:
            queue: deque[tuple[str, int]] = deque([(self.root_url, 0)])
            crawl_depth[self.root_url] = 0
            while queue:
                curr, depth = queue.popleft()
                for nxt in sorted(adjacency.get(curr, ())):
                    if nxt not in crawl_depth:
                        crawl_depth[nxt] = depth + 1
                        queue.append((nxt, depth + 1))

        orphan_pages: list[str] = []
        unreachable_pages: list[str] = []
        dead_end_pages: list[str] = []

        for page_url in sorted(docs_by_url.keys()):
            if page_url in noindex_urls:
                continue
            rel_file = file_by_url[page_url].relative_to(root).as_posix()

            if page_url != self.root_url and in_degree.get(page_url, 0) == 0:
                orphan_pages.append(page_url)
                findings.append(
                    AuditFinding(
                        rule_id="LNK004",
                        severity="ERROR",
                        page_url=page_url,
                        file_path=rel_file,
                        message=f"Orphan page has 0 incoming internal links: {page_url}.",
                        remediation="Link this page from a relevant hub, navigation menu, or sibling spoke.",
                    )
                )

            if self.root_url in docs_by_url:
                if page_url not in crawl_depth:
                    unreachable_pages.append(page_url)
                    findings.append(
                        AuditFinding(
                            rule_id="LNK005",
                            severity="ERROR",
                            page_url=page_url,
                            file_path=rel_file,
                            message=f"Page is unreachable from homepage root via internal links: {page_url}.",
                            remediation="Connect this isolated cluster back to the homepage hub hierarchy.",
                        )
                    )
                elif crawl_depth[page_url] > self.config.max_crawl_depth:
                    findings.append(
                        AuditFinding(
                            rule_id="LNK006",
                            severity="WARNING",
                            page_url=page_url,
                            file_path=rel_file,
                            message=(
                                f"Page crawl depth ({crawl_depth[page_url]} clicks) exceeds "
                                f"budget ({self.config.max_crawl_depth})."
                            ),
                            remediation="Promote link placement onto a higher-level category hub.",
                        )
                    )

            if len(docs_by_url) > 1 and out_degree.get(page_url, 0) == 0:
                dead_end_pages.append(page_url)
                findings.append(
                    AuditFinding(
                        rule_id="LNK007",
                        severity="WARNING",
                        page_url=page_url,
                        file_path=rel_file,
                        message=f"Dead-end page has 0 outgoing internal links: {page_url}.",
                        remediation="Add contextual navigation, breadcrumbs, or related-tool links.",
                    )
                )

        # PageRank & link-equity starvation check (LNK012)
        all_nodes = sorted(docs_by_url.keys())
        pagerank = compute_pagerank(all_nodes, adjacency)
        if self.config.check_pagerank_starvation and len(all_nodes) >= 4:
            uniform = 1.0 / len(all_nodes)
            floor = uniform * self.config.pagerank_starvation_ratio
            for page_url in all_nodes:
                if page_url in noindex_urls:
                    continue
                if pagerank[page_url] < floor:
                    rel_file = file_by_url[page_url].relative_to(root).as_posix()
                    findings.append(
                        AuditFinding(
                            rule_id="LNK012",
                            severity="INFO",
                            page_url=page_url,
                            file_path=rel_file,
                            message=(
                                f"Link-equity starvation: PageRank {pagerank[page_url]:.4f} "
                                f"< floor {floor:.4f} (uniform={uniform:.4f})."
                            ),
                            remediation="Add contextual internal links from high-authority hub pages.",
                        )
                    )

        # Audit _redirects if present (LNK008, LNK009)
        redirects_path = root / "_redirects"
        if redirects_path.is_file():
            rules = parse_redirects_file(redirects_path.read_text(encoding="utf-8", errors="replace"))
            findings.extend(audit_redirects(rules, file_path="_redirects"))

        # Audit robots.txt if present (MAP008-MAP010)
        robots_policy: RobotsPolicy | None = None
        robots_path = root / "robots.txt"
        if robots_path.is_file():
            robots_policy = RobotsPolicy.parse(robots_path.read_text(encoding="utf-8", errors="replace"))
            findings.extend(robots_policy.audit(file_path="robots.txt"))

        # Audit sitemap.xml if present (MAP001-MAP007)
        sitemap_path = root / "sitemap.xml"
        if sitemap_path.is_file():
            findings.extend(
                audit_sitemap_xml(
                    sitemap_path.read_text(encoding="utf-8", errors="replace"),
                    file_path="sitemap.xml",
                    robots_policy=robots_policy,
                    noindex_urls=noindex_urls,
                )
            )

        penalty = sum(SEVERITY_DEDUCTIONS.get(f.severity, 1.0) for f in findings)
        score = max(0.0, round(100.0 - penalty, 2))
        error_count = sum(1 for f in findings if f.severity == "ERROR")
        passed_gate = score >= self.config.min_score and (
            not self.config.fail_on_error or error_count == 0
        )

        metrics = LinkGraphMetrics(
            total_pages=len(all_nodes),
            total_internal_edges=total_edges,
            root_url=self.root_url,
            in_degree=in_degree,
            out_degree=out_degree,
            crawl_depth=crawl_depth,
            orphan_pages=orphan_pages,
            unreachable_pages=unreachable_pages,
            dead_end_pages=dead_end_pages,
            pagerank=pagerank,
        )

        return LinkGraphReport(
            base_url=self.base_url,
            site_root=str(root),
            metrics=metrics,
            findings=findings,
            score=score,
            min_score_threshold=self.config.min_score,
            passed_gate=passed_gate,
        )

    def build_sitemaps_for_directory(
        self,
        site_root: Path,
        *,
        max_urls_per_file: int = DEFAULT_MAX_URLS_PER_SITEMAP,
        max_bytes_per_file: int = DEFAULT_MAX_BYTES_PER_SITEMAP,
        fixed_lastmod: str | None = None,
    ) -> GeneratedSitemapBundle:
        """Scan site_root, exclude noindex & robots-blocked pages, and build deterministic sitemaps."""
        root = site_root.resolve()
        robots_policy: RobotsPolicy | None = None
        robots_path = root / "robots.txt"
        if robots_path.is_file():
            robots_policy = RobotsPolicy.parse(robots_path.read_text(encoding="utf-8", errors="replace"))

        entries: list[SitemapEntry] = []
        for hf in sorted(root.rglob("*.html")):
            raw = hf.read_text(encoding="utf-8", errors="replace")
            doc = parse_html_document(raw)
            if doc.meta_robots and "noindex" in doc.meta_robots:
                continue
            can_url = file_path_to_canonical_url(root, hf, self.base_url)
            if robots_policy is not None:
                parsed = urlparse(can_url)
                if not robots_policy.is_allowed(parsed.path or "/", user_agent="*"):
                    continue
            if fixed_lastmod:
                lm = fixed_lastmod
            else:
                mtime = datetime.fromtimestamp(hf.stat().st_mtime, tz=timezone.utc)
                lm = mtime.strftime("%Y-%m-%d")
            entries.append(SitemapEntry(loc=can_url, lastmod=lm))

        return generate_deterministic_sitemaps(
            entries,
            self.base_url,
            max_urls_per_file=max_urls_per_file,
            max_bytes_per_file=max_bytes_per_file,
            index_lastmod=fixed_lastmod,
        )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sitemap_link_graph_guard.py",
        description="Deterministic Sitemap Generator, Robots.txt Validator & Link Graph CI Gate.",
    )
    parser.add_argument("site_dir", type=Path, help="Built static site directory (e.g., dist/)")
    parser.add_argument("--base-url", required=True, help="Canonical HTTPS base URL")
    parser.add_argument("--max-depth", type=int, default=3, help="Max allowed click depth from root")
    parser.add_argument("--min-score", type=float, default=85.0, help="Minimum 0-100 integrity score")
    parser.add_argument("--allow-errors", action="store_true", help="Pass CI gate based on score even with errors")
    parser.add_argument("--write-sitemap", action="store_true", help="Generate deterministic sitemap(s) into site_dir")
    parser.add_argument("--fixed-lastmod", default=None, help="Override lastmod (YYYY-MM-DD) for deterministic builds")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to save JSON report")
    parser.add_argument("--md-out", type=Path, default=None, help="Optional path to save Markdown report")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    if not args.site_dir.is_dir():
        print(f"Error: site_dir not found: {args.site_dir}", file=sys.stderr)
        return 2

    guard = LinkGraphGuard(
        LinkGraphConfig(
            base_url=args.base_url,
            max_crawl_depth=args.max_depth,
            min_score=args.min_score,
            fail_on_error=not args.allow_errors,
        )
    )

    if args.write_sitemap:
        bundle = guard.build_sitemaps_for_directory(
            args.site_dir,
            fixed_lastmod=args.fixed_lastmod,
        )
        for fname, content in sorted(bundle.files.items()):
            (args.site_dir / fname).write_text(content, encoding="utf-8")

    report = guard.audit_site(args.site_dir)
    if args.json_out:
        args.json_out.write_text(report.to_json(), encoding="utf-8")
    if args.md_out:
        args.md_out.write_text(report.to_markdown(), encoding="utf-8")

    print(report.to_markdown())
    return 0 if report.passed_gate else 1


if __name__ == "__main__":
    raise SystemExit(main())
