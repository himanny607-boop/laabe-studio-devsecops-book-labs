#!/usr/bin/env python3
"""
Book 316 (Lab #111) -- Edge URL Normalizer & Cache Poisoning/Deception Guard,
OWASP CRS Anomaly-Scoring WAF Engine, JA4 Bot Defense Scorer & Composite Edge Rate Limiter.
Zero third-party dependencies (Python 3.11+ stdlib only). Companion to LS-202 ($24).
"""
from __future__ import annotations

import posixpath
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any


UNKEYED_POISON_HEADERS = frozenset(
    {
        "x-forwarded-host",
        "x-host",
        "x-original-url",
        "x-rewrite-url",
        "x-forwarded-scheme",
        "x-forwarded-prefix",
        "forwarded",
    }
)

STATIC_DECEPTION_EXTS = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff2")
SENSITIVE_PATH_PREFIXES = ("/account", "/profile", "/api/", "/billing", "/settings", "/admin")


class EdgeUrlNormalizerAndCacheGuard:
    """Defends against path-traversal WAF bypasses, Web Cache Deception, and unkeyed-header cache poisoning."""

    @staticmethod
    def normalize_path(raw_path: str) -> dict[str, Any]:
        once = urllib.parse.unquote(raw_path)
        twice = urllib.parse.unquote(once)
        double_encoded = twice != once
        cleaned = twice.replace("\\", "/")
        has_traversal = ".." in cleaned or "%2e" in raw_path.lower()
        norm = posixpath.normpath(cleaned if cleaned.startswith("/") else "/" + cleaned)
        if not norm.startswith("/"):
            norm = "/" + norm
        return {
            "raw_path": raw_path,
            "normalized_path": norm,
            "double_encoded": double_encoded,
            "has_traversal": has_traversal,
        }

    @staticmethod
    def sanitize_headers_for_cache(headers: dict[str, str]) -> dict[str, Any]:
        stripped: list[str] = []
        clean_headers: dict[str, str] = {}
        has_auth = False
        for k, v in headers.items():
            kl = k.lower().strip()
            if kl in UNKEYED_POISON_HEADERS:
                stripped.append(kl)
                continue
            if kl in ("authorization", "cookie", "x-api-key"):
                has_auth = True
            clean_headers[kl] = v
        return {
            "clean_headers": clean_headers,
            "stripped_unkeyed_headers": sorted(stripped),
            "cache_bypass_required": has_auth,
        }

    @classmethod
    def detect_web_cache_deception(cls, raw_path: str, headers: dict[str, str]) -> dict[str, Any]:
        info = cls.normalize_path(raw_path)
        norm_l = info["normalized_path"].lower()
        hdr_info = cls.sanitize_headers_for_cache(headers)
        ends_static = any(norm_l.endswith(ext) for ext in STATIC_DECEPTION_EXTS)
        under_sensitive = any(norm_l.startswith(pfx) for pfx in SENSITIVE_PATH_PREFIXES)
        deception = ends_static and (under_sensitive or ";" in raw_path or "%2f" in raw_path.lower())
        return {
            "deception_detected": deception,
            "normalized_path": info["normalized_path"],
            "cache_eligible": (not deception) and (not hdr_info["cache_bypass_required"]),
            "stripped_headers": hdr_info["stripped_unkeyed_headers"],
        }


WAF_SIGNATURES: list[tuple[str, str, int, re.Pattern[str]]] = [
    ("WAF-SQLI-01", "SQL Injection union/tautology", 25, re.compile(r"(?i)(\bunion\s+(all\s+)?select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'1'\s*=\s*'1|\bdrop\s+table\b|;\s*sleep\s*\()")),
    ("WAF-XSS-01", "Cross-Site Scripting payload", 20, re.compile(r"(?i)(<\s*script\b|javascript\s*:|on(error|load|click)\s*=|<\s*svg[^>]+onload)")),
    ("WAF-TRAV-01", "Directory traversal / LFI", 25, re.compile(r"(?i)(\.\./\.\./|/etc/passwd|/proc/self/environ|boot\.ini)")),
    ("WAF-CMDI-01", "OS command injection", 25, re.compile(r"(?i)(;\s*(cat|id|whoami|curl|wget|bash|sh)\b|\$\([^)]+\)|`[^`]+`)")),
    ("WAF-SSRF-01", "Cloud IMDS / internal SSRF probe", 30, re.compile(r"(?i)(169\.254\.169\.254|metadata\.google\.internal|fd00:ec2::254)")),
    ("WAF-JNDI-01", "JNDI / Log4Shell expression", 30, re.compile(r"(?i)\$\{\s*(jndi|lower|upper|env)\s*:")),
    ("WAF-XXE-01", "XML External Entity DTD injection", 25, re.compile(r"(?i)(<!ENTITY\s+\S+\s+SYSTEM|<!DOCTYPE[^>]+SYSTEM)")),
    ("WAF-SSTI-01", "Server-side template injection", 20, re.compile(r"(\{\{\s*7\s*\*\s*7\s*\}\}|\{\{[^}]*__class__[^}]*\}\})")),
]


class EdgeWafRuleEngine:
    """OWASP CRS-style anomaly scoring WAF with HTTP request-smuggling desync detection."""

    def __init__(self, block_threshold: int = 25, challenge_threshold: int = 15, fail_closed: bool = True) -> None:
        self.block_threshold = block_threshold
        self.challenge_threshold = challenge_threshold
        self.fail_closed = fail_closed

    def inspect_request(
        self,
        method: str,
        raw_path: str,
        query: str = "",
        headers: dict[str, str] | None = None,
        body: str = "",
    ) -> dict[str, Any]:
        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        matched: list[dict[str, Any]] = []
        score = 0

        # Check HTTP Request Smuggling (CL.TE / TE.CL desync)
        if "transfer-encoding" in hdrs and "content-length" in hdrs:
            matched.append({"rule_id": "WAF-SMUGGLE-01", "name": "CL+TE request smuggling desync", "points": 35})
            score += 35

        norm_info = EdgeUrlNormalizerAndCacheGuard.normalize_path(raw_path)
        if norm_info["double_encoded"]:
            matched.append({"rule_id": "WAF-ENC-01", "name": "Double URL encoding evasion", "points": 15})
            score += 15

        surface = "\n".join(
            [
                raw_path,
                norm_info["normalized_path"],
                urllib.parse.unquote(query),
                body,
                hdrs.get("user-agent", ""),
                hdrs.get("referer", ""),
            ]
        )
        for rid, name, pts, pat in WAF_SIGNATURES:
            if pat.search(surface):
                matched.append({"rule_id": rid, "name": name, "points": pts})
                score += pts

        if score >= self.block_threshold:
            action = "BLOCK"
        elif score >= self.challenge_threshold:
            action = "CHALLENGE"
        else:
            action = "ALLOW"

        return {
            "action": action,
            "anomaly_score": score,
            "matched_rules": matched,
            "normalized_path": norm_info["normalized_path"],
            "method": method.upper(),
        }


@dataclass(frozen=True)
class BotTelemetrySample:
    ja4: str
    asn: int
    user_agent: str
    http_version: str = "HTTP/2"
    has_js_clearance_cookie: bool = False
    is_datacenter_asn: bool = False
    verified_good_bot: bool = False
    requests_last_10s: int = 1
    leaked_credential_header: bool = False


HEADLESS_UA_RE = re.compile(r"(?i)(HeadlessChrome|PhantomJS|Playwright|Puppeteer|python-requests|curl/|Scrapy|Go-http-client)")
JA4_VALID_RE = re.compile(r"^[tq][0-9]{2}[di][0-9]{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")


class BotFingerprintAndScoringEngine:
    """Deterministic JA4 + behavioral bot scoring (1=automated bot, 99=likely human)."""

    def __init__(self, block_threshold: int = 15, challenge_threshold: int = 35) -> None:
        self.block_threshold = block_threshold
        self.challenge_threshold = challenge_threshold

    def score_request(self, sample: BotTelemetrySample) -> dict[str, Any]:
        if sample.verified_good_bot:
            return {"bot_score": 95, "action": "ALLOW", "signals": ["verified_good_bot"], "ja4_valid": bool(JA4_VALID_RE.match(sample.ja4))}

        score = 88
        signals: list[str] = []
        ja4_valid = bool(JA4_VALID_RE.match(sample.ja4))
        if not ja4_valid:
            score -= 25
            signals.append("malformed_ja4")
        if HEADLESS_UA_RE.search(sample.user_agent):
            score -= 45
            signals.append("headless_or_script_ua")
        if sample.is_datacenter_asn:
            score -= 22
            signals.append("datacenter_asn")
        if sample.http_version.upper() == "HTTP/1.0":
            score -= 20
            signals.append("legacy_http10")
        if sample.requests_last_10s > 25:
            score -= 25
            signals.append("burst_velocity")
        if sample.leaked_credential_header:
            score -= 40
            signals.append("leaked_credential_detected")
        if sample.has_js_clearance_cookie:
            score += 12
            signals.append("valid_clearance_cookie")

        score = max(1, min(99, score))
        if score <= self.block_threshold:
            action = "BLOCK"
        elif score <= self.challenge_threshold:
            action = "CHALLENGE"
        else:
            action = "ALLOW"
        return {"bot_score": score, "action": action, "signals": signals, "ja4_valid": ja4_valid}


class EdgeRateLimiterEngine:
    """Composite (IP prefix + JA4 + route group + API key) fixed/sliding-window edge rate limiter."""

    def __init__(self, max_requests: int, window_sec: int, penalty_sec: int = 60) -> None:
        if max_requests < 1 or window_sec < 1:
            raise ValueError("max_requests and window_sec must be >= 1")
        self.max_requests = max_requests
        self.window_sec = window_sec
        self.penalty_sec = penalty_sec
        self._hits: dict[str, list[int]] = {}
        self._penalties: dict[str, int] = {}

    @staticmethod
    def build_composite_key(ip_prefix: str, ja4: str, route_group: str, api_key_id: str = "anon") -> str:
        return f"{ip_prefix}|{ja4}|{route_group}|{api_key_id}"

    def check_and_record(self, key: str, now_epoch: int) -> dict[str, Any]:
        blocked_until = self._penalties.get(key, 0)
        if now_epoch < blocked_until:
            return {
                "allowed": False,
                "remaining": 0,
                "retry_after_sec": blocked_until - now_epoch,
                "reason": "penalty_active",
            }
        cutoff = now_epoch - self.window_sec
        bucket = [t for t in self._hits.get(key, []) if t > cutoff]
        if len(bucket) >= self.max_requests:
            self._hits[key] = bucket
            self._penalties[key] = now_epoch + self.penalty_sec
            return {
                "allowed": False,
                "remaining": 0,
                "retry_after_sec": self.penalty_sec,
                "reason": "rate_limit_exceeded",
            }
        bucket.append(now_epoch)
        self._hits[key] = bucket
        return {
            "allowed": True,
            "remaining": self.max_requests - len(bucket),
            "retry_after_sec": 0,
            "reason": "ok",
        }
