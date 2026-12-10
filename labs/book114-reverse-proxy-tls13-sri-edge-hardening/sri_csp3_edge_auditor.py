#!/usr/bin/env python3
"""
sri_csp3_edge_auditor.py — Zero-Dependency SRI & CSP Level 3 Frontend Supply-Chain Auditor
Companion Engine to Laabe Studio `tool_80` (Subresource Integrity SRI & CSP Level 3 Gate)
Book114: Reverse Proxy, TLS 1.3, SRI & Edge Hardening Handbook

Pure Python 3.11+ standard library implementation:
- HTML external resource, inline script, event handler, and <meta> CSP parser (html.parser)
- Cryptographic SRI hash generation & W3C strongest-metadata constant-time verification
- CSP Level 3 grammar parser (multi-policy intersection, duplicate detection, nonce entropy)
- 20 deterministic frontend supply-chain & CSP3 rules (`SRI-001` through `SRI-020`)
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, field
import hashlib
import hmac
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from typing import Mapping, Sequence
from urllib.parse import urlparse

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

SRI_ALG_PRIORITY = {"sha512": 3, "sha384": 2, "sha256": 1}
SRI_DIGEST_BYTE_LEN = {"sha256": 32, "sha384": 48, "sha512": 64}

SRI_CSP_RULES: dict[str, dict[str, str]] = {
    "SRI-001": {
        "title": "External Script or Stylesheet Missing Subresource Integrity (SRI)",
        "severity": "CRITICAL",
        "category": "sri-integrity",
        "cwe": "CWE-353",
        "remediation": "Add a cryptographic integrity=\"sha384-...\" (or sha512-...) attribute to every external <script> and <link rel='stylesheet|modulepreload'> tag.",
    },
    "SRI-002": {
        "title": "Weak or Malformed SRI Hash Algorithm",
        "severity": "HIGH",
        "category": "sri-integrity",
        "cwe": "CWE-328",
        "remediation": "Use valid Base64-encoded sha384- or sha512- SRI digests instead of sha256-only or malformed tokens.",
    },
    "SRI-003": {
        "title": "External SRI Resource Missing crossorigin=\"anonymous\"",
        "severity": "HIGH",
        "category": "sri-cors",
        "cwe": "CWE-346",
        "remediation": "Pair every cross-origin integrity attribute with crossorigin=\"anonymous\" so browsers enforce CORS SRI verification without leaking cookies.",
    },
    "SRI-004": {
        "title": "SRI Cryptographic Digest Verification Mismatch",
        "severity": "CRITICAL",
        "category": "sri-integrity",
        "cwe": "CWE-354",
        "remediation": "Block deployment immediately; regenerate deterministic SRI manifests from verified build artifacts and investigate unexpected asset modification.",
    },
    "SRI-005": {
        "title": "Unpinned Mutable CDN Version, High-Risk Polyfill, or Plaintext External Subresource",
        "severity": "HIGH",
        "category": "supply-chain",
        "cwe": "CWE-829",
        "remediation": "Pin exact immutable semver/commit URLs over HTTPS, eliminate dynamic polyfill CDNs, and self-host critical bundles.",
    },
    "SRI-006": {
        "title": "External Subresource Missing Hardened Referrer-Policy",
        "severity": "MEDIUM",
        "category": "privacy-leak",
        "cwe": "CWE-200",
        "remediation": "Add referrerpolicy=\"no-referrer\" or \"strict-origin-when-cross-origin\" on external <script> and <link> elements.",
    },
    "SRI-007": {
        "title": "Unprotected Inline Script, Event Handler, or javascript: URI",
        "severity": "HIGH",
        "category": "dom-xss",
        "cwe": "CWE-79",
        "remediation": "Externalize inline scripts and event handlers, or protect inline blocks with per-request cryptographic nonces or sha384 hashes.",
    },
    "SRI-008": {
        "title": "Missing Enforcing Content-Security-Policy",
        "severity": "CRITICAL",
        "category": "csp3-core",
        "cwe": "CWE-693",
        "remediation": "Deliver an enforcing Content-Security-Policy HTTP response header on every HTML document.",
    },
    "SRI-009": {
        "title": "CSP Permits 'unsafe-inline' Execution",
        "severity": "CRITICAL",
        "category": "csp3-script",
        "cwe": "CWE-79",
        "remediation": "Eliminate 'unsafe-inline' from script-src and default-src; adopt per-request nonces or SHA-384 hashes with 'strict-dynamic'.",
    },
    "SRI-010": {
        "title": "CSP Permits 'unsafe-eval' Dynamic Code Evaluation",
        "severity": "CRITICAL",
        "category": "csp3-script",
        "cwe": "CWE-95",
        "remediation": "Remove 'unsafe-eval' (and avoid 'wasm-unsafe-eval' unless explicitly required) from script-src and default-src.",
    },
    "SRI-011": {
        "title": "CSP Uses Wildcard '*' or Dangerous Scheme Source (data:/http:/https:)",
        "severity": "CRITICAL",
        "category": "csp3-source",
        "cwe": "CWE-1021",
        "remediation": "Remove '*', 'data:', 'blob:', 'http:', and broad CDN host allowlists from script-src and default-src.",
    },
    "SRI-012": {
        "title": "CSP Level 3 Lacks 'strict-dynamic' With Cryptographic Nonce/Hash",
        "severity": "HIGH",
        "category": "csp3-strict",
        "cwe": "CWE-693",
        "remediation": "Adopt Strict CSP Level 3: script-src 'nonce-<random>' 'strict-dynamic' (or hash + 'strict-dynamic') instead of fragile host allowlists.",
    },
    "SRI-013": {
        "title": "Weak, Predictable, Short, or Reused CSP Nonce",
        "severity": "HIGH",
        "category": "csp3-nonce",
        "cwe": "CWE-330",
        "remediation": "Generate at least 128 bits (>= 22 Base64/Base64URL chars) of CSPRNG entropy per HTTP response and never reuse or hardcode nonces.",
    },
    "SRI-014": {
        "title": "CSP Missing object-src 'none'",
        "severity": "HIGH",
        "category": "csp3-plugin",
        "cwe": "CWE-693",
        "remediation": "Explicitly add \"object-src 'none'\" to prevent legacy plugin execution and object-tag injection.",
    },
    "SRI-015": {
        "title": "CSP Missing base-uri 'none' (or 'self')",
        "severity": "HIGH",
        "category": "csp3-base",
        "cwe": "CWE-79",
        "remediation": "Explicitly add \"base-uri 'none'\" (or \"base-uri 'self'\") to block relative script-URL hijacking via injected <base> elements.",
    },
    "SRI-016": {
        "title": "CSP Missing Enforcing frame-ancestors Clickjacking Guard",
        "severity": "HIGH",
        "category": "clickjacking",
        "cwe": "CWE-1021",
        "remediation": "Deliver \"frame-ancestors 'none'\" (or explicit trusted origins) via HTTP Content-Security-Policy header (never rely on <meta> for frame-ancestors).",
    },
    "SRI-017": {
        "title": "CSP Missing Trusted Types Enforcement (require-trusted-types-for 'script')",
        "severity": "HIGH",
        "category": "dom-xss",
        "cwe": "CWE-79",
        "remediation": "Add \"require-trusted-types-for 'script'\" and a narrow \"trusted-types\" policy allowlist to lock down DOM XSS sinks.",
    },
    "SRI-018": {
        "title": "CSP Missing Hardened default-src, form-action, or upgrade-insecure-requests",
        "severity": "MEDIUM",
        "category": "csp3-baseline",
        "cwe": "CWE-693",
        "remediation": "Set default-src 'none' (or 'self'), restrict form-action 'self', and enable upgrade-insecure-requests.",
    },
    "SRI-019": {
        "title": "CSP Syntax Error, Deprecated Directive, or Duplicate Directive Shadowing",
        "severity": "MEDIUM",
        "category": "csp3-syntax",
        "cwe": "CWE-693",
        "remediation": "Remove duplicate directives (CSP3 ignores subsequent duplicates), fix unquoted keywords, and replace deprecated directives (plugin-types, block-all-mixed-content).",
    },
    "SRI-020": {
        "title": "Missing Cross-Origin Isolation & Browser Hardening Headers (COOP/COEP/CORP)",
        "severity": "MEDIUM",
        "category": "cross-origin-isolation",
        "cwe": "CWE-346",
        "remediation": "Emit Cross-Origin-Opener-Policy: same-origin, Cross-Origin-Embedder-Policy: require-corp, Cross-Origin-Resource-Policy: same-origin, and X-Content-Type-Options: nosniff.",
    },
}

KNOWN_CSP_DIRECTIVES = {
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "font-src",
    "connect-src",
    "media-src",
    "object-src",
    "frame-src",
    "child-src",
    "worker-src",
    "manifest-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
    "sandbox",
    "report-uri",
    "report-to",
    "upgrade-insecure-requests",
    "require-trusted-types-for",
    "trusted-types",
    "navigate-to",
    "fenced-frame-src",
    "prefetch-src",
}
DEPRECATED_CSP_DIRECTIVES = {"block-all-mixed-content", "plugin-types", "referrer", "disown-opener"}
UNQUOTED_KEYWORDS = {
    "none",
    "self",
    "unsafe-inline",
    "unsafe-eval",
    "strict-dynamic",
    "unsafe-hashes",
    "report-sample",
    "wasm-unsafe-eval",
}
HIGH_RISK_CDN_HOSTS = {"polyfill.io", "cdn.polyfill.io", "bootcss.com", "cdn.bootcdn.net"}
MUTABLE_VERSION_PATTERNS = (
    re.compile(r"@(latest|next|canary|beta|alpha|main|master)\b", re.IGNORECASE),
    re.compile(r"/(latest|current|nightly|edge)/", re.IGNORECASE),
)
WEAK_NONCE_LITERALS = {"123456", "abcdef", "static", "test", "nonce", "changeme", "default", "devnonce"}


@dataclass(frozen=True)
class SriCspFinding:
    rule_id: str
    severity: str
    category: str
    message: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    cwe: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class ResourceTag:
    tag: str
    url: str
    integrity: str | None
    crossorigin: str | None
    referrerpolicy: str | None
    nonce: str | None
    rel: str | None
    attrs: dict[str, str | None]
    line: int
    is_external: bool
    is_inline: bool = False
    inline_content: str = ""


@dataclass
class ParsedCspPolicy:
    directives: dict[str, list[str]] = field(default_factory=dict)
    duplicates: list[str] = field(default_factory=list)
    unknown_directives: list[str] = field(default_factory=list)
    deprecated_directives: list[str] = field(default_factory=list)
    unquoted_keywords: list[tuple[str, str]] = field(default_factory=list)
    raw: str = ""


# ---------------------------------------------------------------------------
# Cryptographic SRI Functions (W3C SRI Spec Compliant)
# ---------------------------------------------------------------------------


def compute_sri_hash(content: bytes, algorithm: str = "sha384") -> str:
    """Compute a W3C Subresource Integrity token (`sha256-`, `sha384-`, or `sha512-`)."""
    alg = algorithm.lower().strip()
    if alg not in SRI_ALG_PRIORITY:
        raise ValueError(f"Unsupported SRI hash algorithm '{algorithm}'. Choose from sha256, sha384, sha512.")
    digest = hashlib.new(alg, content).digest()
    b64 = base64.b64encode(digest).decode("ascii")
    return f"{alg}-{b64}"


def parse_integrity_attribute(attr: str) -> list[tuple[str, str, bool]]:
    """
    Parse an HTML `integrity` attribute into tuples of (algorithm, base64_digest, is_valid_format).
    Supports optional `?options` suffix per W3C SRI specification.
    """
    results: list[tuple[str, str, bool]] = []
    for raw_tok in attr.strip().split():
        tok = raw_tok.split("?", 1)[0]
        if "-" not in tok:
            results.append(("unknown", tok, False))
            continue
        alg, b64_val = tok.split("-", 1)
        alg_l = alg.lower()
        if alg_l not in SRI_DIGEST_BYTE_LEN:
            results.append((alg_l, b64_val, False))
            continue
        try:
            decoded = base64.b64decode(b64_val.encode("ascii"), validate=True)
            is_valid = len(decoded) == SRI_DIGEST_BYTE_LEN[alg_l]
        except Exception:
            is_valid = False
        results.append((alg_l, b64_val, is_valid))
    return results


def verify_sri_bytes(content: bytes, integrity_attr: str) -> tuple[bool, str]:
    """
    Verify raw asset bytes against an HTML `integrity` attribute using the W3C SRI
    strongest-metadata selection rule and constant-time comparison.
    """
    parsed = parse_integrity_attribute(integrity_attr)
    valid_entries = [(alg, b64) for alg, b64, ok in parsed if ok and alg in SRI_ALG_PRIORITY]
    if not valid_entries:
        return False, "No valid SRI digest token present"

    max_prio = max(SRI_ALG_PRIORITY[alg] for alg, _ in valid_entries)
    strongest = [(alg, b64) for alg, b64 in valid_entries if SRI_ALG_PRIORITY[alg] == max_prio]

    for alg, expected_b64 in strongest:
        actual_token = compute_sri_hash(content, alg)
        actual_b64 = actual_token.split("-", 1)[1]
        if hmac.compare_digest(actual_b64, expected_b64):
            return True, f"Verified with {alg}"

    expected_algs = sorted({a for a, _ in strongest})
    return False, f"Digest mismatch for strongest algorithm(s): {', '.join(expected_algs)}"


def generate_sri_manifest(
    assets: Mapping[str, bytes],
    algorithms: Sequence[str] = ("sha384", "sha512"),
) -> dict[str, dict[str, object]]:
    """Deterministically generate a build-time SRI manifest for a mapping of asset paths to bytes."""
    manifest: dict[str, dict[str, object]] = {}
    for asset_path in sorted(assets.keys()):
        data = assets[asset_path]
        tokens = [compute_sri_hash(data, alg) for alg in algorithms]
        manifest[asset_path] = {
            "bytes": len(data),
            "integrity": " ".join(tokens),
            "digests": {alg: tok for alg, tok in zip(algorithms, tokens)},
        }
    return manifest


# ---------------------------------------------------------------------------
# Pure-Python HTML Resource & Inline Code Parser
# ---------------------------------------------------------------------------


class EdgeHTMLResourceParser(HTMLParser):
    """Extracts external/inline scripts, stylesheets, event handlers, javascript: URIs, and <meta> CSP."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.resources: list[ResourceTag] = []
        self.meta_csps: list[tuple[str, int, bool]] = []  # (content, line, is_report_only)
        self.inline_events: list[tuple[str, str, int]] = []  # (tag, attr, line)
        self.js_uris: list[tuple[str, str, int]] = []
        self._in_script = False
        self._current_script: ResourceTag | None = None
        self._script_buf: list[str] = []

    def _is_external_url(self, url: str) -> bool:
        u = url.strip()
        if not u:
            return False
        return u.startswith(("https://", "http://", "//"))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        line, _ = self.getpos()
        attr_map = {k.lower(): v for k, v in attrs}

        # Check inline event handlers (on*) and javascript: URIs
        for k, v in attrs:
            kl = k.lower()
            if kl.startswith("on") and len(kl) > 2:
                self.inline_events.append((t, kl, line))
            if kl in ("href", "src", "action", "formaction") and v and v.strip().lower().startswith("javascript:"):
                self.js_uris.append((t, f"{kl}={v.strip()[:40]}", line))

        if t == "meta":
            he = (attr_map.get("http-equiv") or "").strip().lower()
            content = (attr_map.get("content") or "").strip()
            if he == "content-security-policy" and content:
                self.meta_csps.append((content, line, False))
            elif he == "content-security-policy-report-only" and content:
                self.meta_csps.append((content, line, True))

        if t == "script":
            src = (attr_map.get("src") or "").strip()
            res = ResourceTag(
                tag="script",
                url=src,
                integrity=attr_map.get("integrity"),
                crossorigin=attr_map.get("crossorigin"),
                referrerpolicy=attr_map.get("referrerpolicy"),
                nonce=attr_map.get("nonce"),
                rel=None,
                attrs=attr_map,
                line=line,
                is_external=self._is_external_url(src),
                is_inline=(src == ""),
            )
            self.resources.append(res)
            if res.is_inline:
                self._in_script = True
                self._current_script = res
                self._script_buf = []

        elif t == "link":
            rel = (attr_map.get("rel") or "").strip().lower()
            rel_tokens = set(rel.split())
            href = (attr_map.get("href") or "").strip()
            if rel_tokens & {"stylesheet", "modulepreload"} or (
                "preload" in rel_tokens and (attr_map.get("as") or "").lower() in ("script", "style")
            ):
                res = ResourceTag(
                    tag="link",
                    url=href,
                    integrity=attr_map.get("integrity"),
                    crossorigin=attr_map.get("crossorigin"),
                    referrerpolicy=attr_map.get("referrerpolicy"),
                    nonce=attr_map.get("nonce"),
                    rel=rel,
                    attrs=attr_map,
                    line=line,
                    is_external=self._is_external_url(href),
                    is_inline=False,
                )
                self.resources.append(res)

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            if self._current_script is not None:
                self._current_script.inline_content = "".join(self._script_buf)
            self._in_script = False
            self._current_script = None
            self._script_buf = []


# ---------------------------------------------------------------------------
# Pure-Python CSP Level 3 Grammar Parser
# ---------------------------------------------------------------------------


def parse_csp_policies(header_value: str) -> list[ParsedCspPolicy]:
    """Parse one or more comma-separated CSP Level 3 policy strings."""
    policies: list[ParsedCspPolicy] = []
    for raw_pol in header_value.split(","):
        pol_str = raw_pol.strip()
        if not pol_str:
            continue
        parsed = ParsedCspPolicy(raw=pol_str)
        for segment in pol_str.split(";"):
            seg = segment.strip()
            if not seg:
                continue
            parts = seg.split()
            d_name = parts[0].lower()
            d_vals = parts[1:]

            if d_name in parsed.directives:
                parsed.duplicates.append(d_name)
                continue  # Per W3C CSP3 §2.2.1, subsequent duplicate directives are ignored

            parsed.directives[d_name] = d_vals

            if d_name in DEPRECATED_CSP_DIRECTIVES:
                parsed.deprecated_directives.append(d_name)
            elif d_name not in KNOWN_CSP_DIRECTIVES:
                parsed.unknown_directives.append(d_name)

            for v in d_vals:
                vl = v.lower()
                if vl in UNQUOTED_KEYWORDS:
                    parsed.unquoted_keywords.append((d_name, v))
        policies.append(parsed)
    return policies


def _make_finding(
    rule_id: str,
    message: str,
    file_path: str,
    line: int,
    evidence: str,
    severity_override: str | None = None,
) -> SriCspFinding:
    meta = SRI_CSP_RULES[rule_id]
    return SriCspFinding(
        rule_id=rule_id,
        severity=severity_override or meta["severity"],
        category=meta["category"],
        message=message,
        file_path=file_path,
        line=line,
        evidence=evidence,
        remediation=meta["remediation"],
        cwe=meta["cwe"],
    )


def _extract_nonces(values: Sequence[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        m = re.match(r"^'nonce-([^']+)'$", v, re.IGNORECASE)
        if m:
            out.append(m.group(1))
    return out


def _extract_hashes(values: Sequence[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        if re.match(r"^'(sha256|sha384|sha512)-[^']+'$", v, re.IGNORECASE):
            out.append(v.strip("'"))
    return out


# ---------------------------------------------------------------------------
# CSP Level 3 Policy Auditor (`SRI-008` – `SRI-019`)
# ---------------------------------------------------------------------------


def audit_csp_policy(
    csp_header: str | None,
    file_path: str = "response-headers",
    line: int = 1,
    is_meta_csp: bool = False,
    seen_nonces: set[str] | None = None,
) -> list[SriCspFinding]:
    findings: list[SriCspFinding] = []
    if not csp_header or not csp_header.strip():
        findings.append(
            _make_finding(
                "SRI-008",
                "No enforcing Content-Security-Policy header or meta policy found.",
                file_path,
                line,
                "Content-Security-Policy: <missing>",
            )
        )
        return findings

    policies = parse_csp_policies(csp_header)
    if not policies:
        findings.append(
            _make_finding(
                "SRI-008",
                "Content-Security-Policy is empty after parsing.",
                file_path,
                line,
                csp_header[:80],
            )
        )
        return findings

    nonce_tracker = seen_nonces if seen_nonces is not None else set()

    for pol in policies:
        dirs = pol.directives

        # SRI-019: Syntax errors, duplicates, deprecated & unknown directives
        for dup in pol.duplicates:
            findings.append(
                _make_finding(
                    "SRI-019",
                    f"Duplicate CSP directive '{dup}' is silently ignored by browsers (CSP3 §2.2.1).",
                    file_path,
                    line,
                    dup,
                )
            )
        for dep in pol.deprecated_directives:
            findings.append(
                _make_finding(
                    "SRI-019",
                    f"Deprecated CSP directive '{dep}' used.",
                    file_path,
                    line,
                    dep,
                )
            )
        for unk in pol.unknown_directives:
            findings.append(
                _make_finding(
                    "SRI-019",
                    f"Unknown or misspelled CSP directive '{unk}'.",
                    file_path,
                    line,
                    unk,
                )
            )
        for d_name, kw in pol.unquoted_keywords:
            findings.append(
                _make_finding(
                    "SRI-019",
                    f"Unquoted CSP keyword '{kw}' in '{d_name}' will be treated as a hostname instead of '{kw!r}'.",
                    file_path,
                    line,
                    f"{d_name} {kw}",
                    severity_override="HIGH",
                )
            )

        effective_script_dir = "script-src" if "script-src" in dirs else "default-src"
        script_vals = dirs.get("script-src", dirs.get("default-src", []))
        script_vals_low = [v.lower() for v in script_vals]
        script_elem_vals = dirs.get("script-src-elem", [])
        combined_script_vals = script_vals + script_elem_vals
        combined_low = [v.lower() for v in combined_script_vals]

        nonces = _extract_nonces(combined_script_vals)
        hashes = _extract_hashes(combined_script_vals)
        has_strict_dynamic = "'strict-dynamic'" in combined_low

        # SRI-009: unsafe-inline
        if "'unsafe-inline'" in combined_low:
            if not (has_strict_dynamic and (nonces or hashes)):
                findings.append(
                    _make_finding(
                        "SRI-009",
                        f"'{effective_script_dir}' allows 'unsafe-inline' without nonce/hash + 'strict-dynamic' neutralization.",
                        file_path,
                        line,
                        f"{effective_script_dir} {' '.join(script_vals)}",
                    )
                )

        # SRI-010: unsafe-eval
        for bad_eval in ("'unsafe-eval'", "'wasm-unsafe-eval'"):
            if bad_eval in combined_low:
                sev = "CRITICAL" if bad_eval == "'unsafe-eval'" else "MEDIUM"
                findings.append(
                    _make_finding(
                        "SRI-010",
                        f"'{effective_script_dir}' permits dynamic code evaluation via {bad_eval}.",
                        file_path,
                        line,
                        f"{effective_script_dir} {bad_eval}",
                        severity_override=sev,
                    )
                )

        # SRI-011: Wildcard * or dangerous schemes (data:, http:, https:, blob:)
        for tok in combined_script_vals:
            tl = tok.lower()
            if tl in ("*", "http:", "https:", "data:", "blob:", "filesystem:") or tl.startswith("*."):
                if not (has_strict_dynamic and (nonces or hashes) and tl in ("https:", "http:")):
                    findings.append(
                        _make_finding(
                            "SRI-011",
                            f"Overly permissive script source '{tok}' in '{effective_script_dir}' enables script injection bypasses.",
                            file_path,
                            line,
                            f"{effective_script_dir} {tok}",
                        )
                    )
                    break

        # SRI-012: Missing strict-dynamic with nonce/hash (unless script-src 'none')
        if script_vals_low != ["'none'"]:
            if not (has_strict_dynamic and (nonces or hashes)):
                findings.append(
                    _make_finding(
                        "SRI-012",
                        "CSP script policy does not enforce Strict CSP Level 3 ('nonce-...' or hash + 'strict-dynamic').",
                        file_path,
                        line,
                        f"{effective_script_dir} {' '.join(script_vals)}",
                    )
                )

        # SRI-013: Nonce entropy & reuse validation
        all_policy_nonces = _extract_nonces(
            [v for vals in dirs.values() for v in vals]
        )
        for nc in all_policy_nonces:
            nc_low = nc.lower()
            if len(nc) < 22 or any(lit in nc_low for lit in WEAK_NONCE_LITERALS) or len(set(nc)) < 6:
                findings.append(
                    _make_finding(
                        "SRI-013",
                        f"Weak or low-entropy CSP nonce '{nc}' detected (minimum 128-bit / >= 22 Base64 chars required).",
                        file_path,
                        line,
                        f"'nonce-{nc}'",
                    )
                )
            elif nc in nonce_tracker:
                findings.append(
                    _make_finding(
                        "SRI-013",
                        f"CSP nonce '{nc[:12]}...' reused across responses/elements; nonces must be unique per HTTP response.",
                        file_path,
                        line,
                        f"'nonce-{nc[:12]}...'",
                    )
                )
            else:
                nonce_tracker.add(nc)

        # SRI-014: object-src 'none'
        obj_vals = [v.lower() for v in dirs.get("object-src", [])]
        if obj_vals != ["'none'"]:
            findings.append(
                _make_finding(
                    "SRI-014",
                    "CSP does not explicitly lock down plugin execution with \"object-src 'none'\".",
                    file_path,
                    line,
                    f"object-src {' '.join(obj_vals) if obj_vals else '<missing>'}",
                )
            )

        # SRI-015: base-uri 'none' or 'self'
        base_vals = [v.lower() for v in dirs.get("base-uri", [])]
        if not base_vals or not set(base_vals).issubset({"'none'", "'self'"}):
            findings.append(
                _make_finding(
                    "SRI-015",
                    "CSP does not restrict <base> tag injection with \"base-uri 'none'\" (or 'self').",
                    file_path,
                    line,
                    f"base-uri {' '.join(base_vals) if base_vals else '<missing>'}",
                )
            )

        # SRI-016: frame-ancestors
        fa_vals = [v.lower() for v in dirs.get("frame-ancestors", [])]
        if is_meta_csp and "frame-ancestors" in dirs:
            findings.append(
                _make_finding(
                    "SRI-016",
                    "'frame-ancestors' inside HTML <meta> CSP is ignored by browsers; deliver it via HTTP header.",
                    file_path,
                    line,
                    f"frame-ancestors {' '.join(fa_vals)}",
                )
            )
        elif not fa_vals or "*" in fa_vals or "https:" in fa_vals or "http:" in fa_vals:
            findings.append(
                _make_finding(
                    "SRI-016",
                    "Missing or wildcard 'frame-ancestors' directive leaves pages exposed to clickjacking.",
                    file_path,
                    line,
                    f"frame-ancestors {' '.join(fa_vals) if fa_vals else '<missing>'}",
                )
            )

        # SRI-017: Trusted Types
        tt_req = [v.lower() for v in dirs.get("require-trusted-types-for", [])]
        if "'script'" not in tt_req:
            findings.append(
                _make_finding(
                    "SRI-017",
                    "Missing \"require-trusted-types-for 'script'\" DOM XSS sink protection.",
                    file_path,
                    line,
                    "require-trusted-types-for <missing>",
                )
            )

        # SRI-018: Baseline default-src / form-action / upgrade-insecure-requests
        def_vals = [v.lower() for v in dirs.get("default-src", [])]
        form_vals = [v.lower() for v in dirs.get("form-action", [])]
        missing_base = []
        if not def_vals or not set(def_vals).issubset({"'none'", "'self'"}):
            missing_base.append("default-src 'none'|'self'")
        if not form_vals or "*" in form_vals:
            missing_base.append("form-action")
        if "upgrade-insecure-requests" not in dirs:
            missing_base.append("upgrade-insecure-requests")
        if missing_base:
            findings.append(
                _make_finding(
                    "SRI-018",
                    f"CSP baseline hardening incomplete; missing/weak: {', '.join(missing_base)}.",
                    file_path,
                    line,
                    ", ".join(missing_base),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Full HTML + Headers + Asset Bytes Auditor (`SRI-001` – `SRI-020`)
# ---------------------------------------------------------------------------


def audit_html_and_headers(
    html_text: str,
    file_path: str = "index.html",
    response_headers: Mapping[str, str] | None = None,
    local_assets: Mapping[str, bytes] | None = None,
    require_isolation_headers: bool = False,
) -> list[SriCspFinding]:
    parser = EdgeHTMLResourceParser()
    parser.feed(html_text)
    parser.close()

    findings: list[SriCspFinding] = []
    norm_headers = {k.lower(): v for k, v in (response_headers or {}).items()}
    assets_map = local_assets or {}

    # Inspect CSP from HTTP response header or <meta>
    enforcing_csp = norm_headers.get("content-security-policy")
    report_only_csp = norm_headers.get("content-security-policy-report-only")

    csp_nonces: set[str] = set()
    csp_hashes: set[str] = set()

    if enforcing_csp:
        findings.extend(audit_csp_policy(enforcing_csp, file_path=file_path, line=1, is_meta_csp=False))
        for pol in parse_csp_policies(enforcing_csp):
            s_vals = pol.directives.get("script-src", pol.directives.get("default-src", []))
            csp_nonces.update(_extract_nonces(s_vals))
            csp_hashes.update(_extract_hashes(s_vals))
    elif parser.meta_csps:
        enforcing_metas = [(c, ln) for c, ln, ro in parser.meta_csps if not ro]
        if not enforcing_metas:
            findings.append(
                _make_finding(
                    "SRI-008",
                    "Only Content-Security-Policy-Report-Only meta tag present; no enforcing CSP active.",
                    file_path,
                    parser.meta_csps[0][1],
                    "Content-Security-Policy-Report-Only",
                )
            )
        else:
            for meta_c, meta_ln in enforcing_metas:
                findings.extend(audit_csp_policy(meta_c, file_path=file_path, line=meta_ln, is_meta_csp=True))
                for pol in parse_csp_policies(meta_c):
                    s_vals = pol.directives.get("script-src", pol.directives.get("default-src", []))
                    csp_nonces.update(_extract_nonces(s_vals))
                    csp_hashes.update(_extract_hashes(s_vals))
    else:
        msg = (
            "Only Content-Security-Policy-Report-Only header present; no enforcing CSP active."
            if report_only_csp
            else "No enforcing Content-Security-Policy header or <meta> policy found."
        )
        findings.append(
            _make_finding(
                "SRI-008",
                msg,
                file_path,
                1,
                "Content-Security-Policy: <missing>",
            )
        )

    # Inspect HTML resource tags (SRI-001 through SRI-007)
    for res in parser.resources:
        if res.is_external:
            parsed_url = urlparse(res.url if not res.url.startswith("//") else f"https:{res.url}")
            host = (parsed_url.hostname or "").lower()

            # SRI-005: Plaintext HTTP, protocol-relative //, mutable version, or high-risk CDN
            if res.url.startswith("http://") or res.url.startswith("//"):
                findings.append(
                    _make_finding(
                        "SRI-005",
                        f"External <{res.tag}> uses plaintext or protocol-relative URL '{res.url}'.",
                        file_path,
                        res.line,
                        res.url,
                    )
                )
            elif host in HIGH_RISK_CDN_HOSTS or any(p.search(res.url) for p in MUTABLE_VERSION_PATTERNS):
                findings.append(
                    _make_finding(
                        "SRI-005",
                        f"External <{res.tag}> references mutable version or high-risk dynamic CDN '{res.url}'.",
                        file_path,
                        res.line,
                        res.url,
                    )
                )

            # SRI-001: Missing integrity attribute
            if not res.integrity or not res.integrity.strip():
                findings.append(
                    _make_finding(
                        "SRI-001",
                        f"External <{res.tag}> '{res.url}' is missing an 'integrity' SRI attribute.",
                        file_path,
                        res.line,
                        f"<{res.tag} src/href=\"{res.url}\">",
                    )
                )
            else:
                # SRI-002: Algorithm strength & format validation
                parsed_digests = parse_integrity_attribute(res.integrity)
                valid_algs = [alg for alg, _, ok in parsed_digests if ok]
                invalid_tokens = [f"{alg}-{val}" for alg, val, ok in parsed_digests if not ok]
                if invalid_tokens or not valid_algs:
                    findings.append(
                        _make_finding(
                            "SRI-002",
                            f"Malformed or unsupported SRI digest token(s) on '{res.url}': {res.integrity}",
                            file_path,
                            res.line,
                            res.integrity,
                        )
                    )
                elif not any(a in ("sha384", "sha512") for a in valid_algs):
                    findings.append(
                        _make_finding(
                            "SRI-002",
                            f"External <{res.tag}> '{res.url}' relies solely on sha256; upgrade to sha384 or sha512.",
                            file_path,
                            res.line,
                            res.integrity,
                            severity_override="MEDIUM",
                        )
                    )

                # SRI-003: Missing crossorigin="anonymous"
                co = (res.crossorigin or "").strip().lower()
                if co not in ("anonymous", "use-credentials"):
                    findings.append(
                        _make_finding(
                            "SRI-003",
                            f"External <{res.tag}> '{res.url}' has SRI integrity but lacks crossorigin=\"anonymous\".",
                            file_path,
                            res.line,
                            f"<{res.tag} integrity=... crossorigin={res.crossorigin!r}>",
                        )
                    )

                # SRI-004: Cryptographic verification against pinned/local asset bytes
                asset_bytes = assets_map.get(res.url)
                if asset_bytes is None:
                    base_name = Path(parsed_url.path).name
                    asset_bytes = assets_map.get(base_name)
                if asset_bytes is not None:
                    ok, detail = verify_sri_bytes(asset_bytes, res.integrity)
                    if not ok:
                        findings.append(
                            _make_finding(
                                "SRI-004",
                                f"SRI hash verification FAILED for '{res.url}' ({detail}).",
                                file_path,
                                res.line,
                                res.integrity,
                            )
                        )

            # SRI-006: Referrer policy on external resources
            rp = (res.referrerpolicy or "").strip().lower()
            if rp not in ("no-referrer", "strict-origin", "strict-origin-when-cross-origin", "same-origin"):
                findings.append(
                    _make_finding(
                        "SRI-006",
                        f"External <{res.tag}> '{res.url}' omits hardened referrerpolicy (e.g., no-referrer).",
                        file_path,
                        res.line,
                        res.url,
                    )
                )

        elif res.is_inline and res.tag == "script":
            content_bytes = res.inline_content.encode("utf-8")
            if content_bytes.strip():
                has_matching_nonce = bool(res.nonce and res.nonce in csp_nonces)
                has_matching_hash = any(
                    compute_sri_hash(content_bytes, alg) in csp_hashes
                    for alg in ("sha256", "sha384", "sha512")
                )
                if not (has_matching_nonce or has_matching_hash):
                    findings.append(
                        _make_finding(
                            "SRI-007",
                            "Inline <script> block lacks a CSP-authorized nonce or cryptographic hash.",
                            file_path,
                            res.line,
                            "<script>...</script>",
                        )
                    )

    # SRI-007: Inline event handlers & javascript: URIs
    for tag_n, ev_attr, ev_line in parser.inline_events:
        findings.append(
            _make_finding(
                "SRI-007",
                f"Inline DOM event handler '{ev_attr}' on <{tag_n}> violates Strict CSP and expands DOM XSS surface.",
                file_path,
                ev_line,
                f"<{tag_n} {ev_attr}=...>",
            )
        )
    for tag_n, js_ev, js_line in parser.js_uris:
        findings.append(
            _make_finding(
                "SRI-007",
                f"Dangerous javascript: URI found on <{tag_n}>.",
                file_path,
                js_line,
                js_ev,
            )
        )

    # SRI-020: Complementary Cross-Origin Isolation & Browser Hardening Headers
    if response_headers is not None or require_isolation_headers:
        expected_headers = {
            "cross-origin-opener-policy": "same-origin",
            "cross-origin-embedder-policy": "require-corp",
            "cross-origin-resource-policy": "same-origin",
            "x-content-type-options": "nosniff",
        }
        missing_iso: list[str] = []
        for hkey, req_val in expected_headers.items():
            actual = norm_headers.get(hkey, "").strip().lower()
            if not actual or (hkey == "x-content-type-options" and actual != "nosniff"):
                missing_iso.append(f"{hkey}: {req_val}")
            elif hkey == "cross-origin-opener-policy" and actual not in ("same-origin", "same-origin-allow-popups"):
                missing_iso.append(f"{hkey}: {req_val}")
            elif hkey == "cross-origin-embedder-policy" and actual not in ("require-corp", "credentialless"):
                missing_iso.append(f"{hkey}: {req_val}")
            elif hkey == "cross-origin-resource-policy" and actual not in ("same-origin", "same-site"):
                missing_iso.append(f"{hkey}: {req_val}")
        if missing_iso:
            findings.append(
                _make_finding(
                    "SRI-020",
                    f"Missing or weak Cross-Origin Isolation / MIME hardening header(s): {', '.join(missing_iso)}.",
                    file_path,
                    1,
                    ", ".join(missing_iso),
                )
            )

    return findings


def summarize_sri_findings(findings: Sequence[SriCspFinding]) -> dict[str, object]:
    counts = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "total": len(findings),
        "by_severity": counts,
        "rules_triggered": sorted({f.rule_id for f in findings}),
    }


if __name__ == "__main__":
    import argparse
    import sys

    ap = argparse.ArgumentParser(description="Zero-Dependency SRI & CSP Level 3 Auditor (SRI-001..SRI-020)")
    ap.add_argument("--html", help="Path to HTML document to audit")
    ap.add_argument("--csp", help="Raw Content-Security-Policy header value to audit")
    ap.add_argument("--headers-json", help="Path to JSON map of HTTP response headers")
    ap.add_argument("--hash-file", help="Compute sha384 & sha512 SRI tokens for a local file and exit")
    args = ap.parse_args()

    if args.hash_file:
        data = Path(args.hash_file).read_bytes()
        print(json.dumps(generate_sri_manifest({args.hash_file: data}), indent=2))
        sys.exit(0)

    headers: dict[str, str] | None = None
    if args.headers_json:
        headers = json.loads(Path(args.headers_json).read_text(encoding="utf-8"))
    if args.csp:
        headers = dict(headers or {})
        headers["Content-Security-Policy"] = args.csp

    findings: list[SriCspFinding] = []
    if args.html:
        html_src = Path(args.html).read_text(encoding="utf-8")
        findings.extend(audit_html_and_headers(html_src, file_path=args.html, response_headers=headers))
    elif args.csp:
        findings.extend(audit_csp_policy(args.csp, file_path="cli-csp"))
    else:
        print("Provide --html, --csp, or --hash-file", file=sys.stderr)
        sys.exit(2)

    print(json.dumps({"summary": summarize_sri_findings(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
    sys.exit(1 if any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["HIGH"] for f in findings) else 0)
