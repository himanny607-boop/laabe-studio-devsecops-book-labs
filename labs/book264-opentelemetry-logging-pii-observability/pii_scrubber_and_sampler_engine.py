#!/usr/bin/env python3
"""
Book264 Lab Module 3: Zero-Dependency PII & Secret Scrubber, Tail-Based Span Sampler & Telemetry FinOps Engine.
Zero third-party dependencies (Python 3.11+ stdlib only).
Detects and scrubs emails, SSNs, Luhn-verified payment card PANs, JWTs, Bearer/API tokens,
US phone numbers, IPv4 addresses, sensitive HTTP headers, and nested JSON payloads; supports
keyed HMAC-SHA256 pseudonymization, deterministic tail-based sampling, and FinOps cost modeling.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Any


EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b", re.IGNORECASE)
API_KEY_RE = re.compile(r"\b(?:sk|pk|otel|ddapi)[_-][A-Za-z0-9_-]{12,}\b", re.IGNORECASE)
PHONE_RE = re.compile(r"(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "password",
        "passwd",
        "secret",
        "ssn",
        "credit_card",
        "card_number",
        "token",
        "access_token",
        "refresh_token",
    }
)


def luhn_check(digits: str) -> bool:
    clean = re.sub(r"\D", "", digits)
    if not (13 <= len(clean) <= 19):
        return False
    total = 0
    rev = clean[::-1]
    for i, ch in enumerate(rev):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return (total % 10) == 0


def hmac_pseudonymize(value: str, secret_key: bytes, prefix: str = "pseudo") -> str:
    digest = hmac.new(secret_key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return f"{prefix}_{digest}"


def scrub_text(text: str, *, hmac_key: bytes | None = None, scrub_ip: bool = True) -> tuple[str, dict[str, int]]:
    counts = {"email": 0, "ssn": 0, "card": 0, "jwt": 0, "bearer": 0, "api_key": 0, "phone": 0, "ipv4": 0}
    out = text

    def _repl_jwt(m: re.Match[str]) -> str:
        counts["jwt"] += 1
        return "[REDACTED_JWT]"

    def _repl_bearer(m: re.Match[str]) -> str:
        counts["bearer"] += 1
        return "Bearer [REDACTED_TOKEN]"

    def _repl_apikey(m: re.Match[str]) -> str:
        counts["api_key"] += 1
        return "[REDACTED_API_KEY]"

    def _repl_email(m: re.Match[str]) -> str:
        counts["email"] += 1
        return hmac_pseudonymize(m.group(0).lower(), hmac_key, "email") if hmac_key else "[REDACTED_EMAIL]"

    def _repl_ssn(m: re.Match[str]) -> str:
        counts["ssn"] += 1
        return "[REDACTED_SSN]"

    def _repl_card(m: re.Match[str]) -> str:
        raw = m.group(0)
        if luhn_check(raw):
            counts["card"] += 1
            return "[REDACTED_PAN]"
        return raw

    def _repl_phone(m: re.Match[str]) -> str:
        counts["phone"] += 1
        return "[REDACTED_PHONE]"

    def _repl_ip(m: re.Match[str]) -> str:
        counts["ipv4"] += 1
        return hmac_pseudonymize(m.group(0), hmac_key, "ip") if hmac_key else "[REDACTED_IP]"

    out = JWT_RE.sub(_repl_jwt, out)
    out = BEARER_RE.sub(_repl_bearer, out)
    out = API_KEY_RE.sub(_repl_apikey, out)
    out = EMAIL_RE.sub(_repl_email, out)
    out = SSN_RE.sub(_repl_ssn, out)
    out = CARD_CANDIDATE_RE.sub(_repl_card, out)
    out = PHONE_RE.sub(_repl_phone, out)
    if scrub_ip:
        out = IPV4_RE.sub(_repl_ip, out)
    return out, counts


def scrub_payload(obj: Any, *, hmac_key: bytes | None = None, scrub_ip: bool = True) -> tuple[Any, dict[str, int]]:
    totals = {"email": 0, "ssn": 0, "card": 0, "jwt": 0, "bearer": 0, "api_key": 0, "phone": 0, "ipv4": 0, "sensitive_key": 0}

    def _merge(c: dict[str, int]) -> None:
        for k, v in c.items():
            totals[k] = totals.get(k, 0) + v

    def _walk(node: Any) -> Any:
        if isinstance(node, dict):
            clean_dict: dict[str, Any] = {}
            for k, v in node.items():
                if str(k).lower() in SENSITIVE_KEYS:
                    totals["sensitive_key"] += 1
                    clean_dict[k] = "[REDACTED_FIELD]"
                else:
                    clean_dict[k] = _walk(v)
            return clean_dict
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, str):
            s, c = scrub_text(node, hmac_key=hmac_key, scrub_ip=scrub_ip)
            _merge(c)
            return s
        return node

    return _walk(obj), totals


@dataclass(frozen=True)
class TraceSummaryForSampling:
    trace_id: str
    route: str
    has_error: bool
    duration_ms: float
    is_vip_tenant: bool = False


class TailBasedSampler:
    """Deterministic OpenTelemetry tail-based sampler preserving 100% errors/slow/VIP while dropping healthchecks."""

    def __init__(
        self,
        *,
        slow_threshold_ms: float = 500.0,
        baseline_sample_rate: float = 0.05,
        drop_routes: tuple[str, ...] = ("/healthz", "/readyz", "/livez", "/metrics"),
    ) -> None:
        self.slow_threshold_ms = slow_threshold_ms
        self.baseline_sample_rate = max(0.0, min(1.0, baseline_sample_rate))
        self.drop_routes = set(drop_routes)

    def should_keep(self, trace: TraceSummaryForSampling) -> tuple[bool, str]:
        if trace.route in self.drop_routes and not trace.has_error:
            return False, "dropped_healthcheck"
        if trace.has_error:
            return True, "kept_error_100pct"
        if trace.duration_ms >= self.slow_threshold_ms:
            return True, "kept_slow_p99"
        if trace.is_vip_tenant:
            return True, "kept_vip_tenant"
        bucket = int(hashlib.sha256(trace.trace_id.encode("utf-8")).hexdigest()[:8], 16) / 0xFFFFFFFF
        if bucket < self.baseline_sample_rate:
            return True, "kept_baseline_sample"
        return False, "dropped_baseline_unsampled"


def calculate_telemetry_finops_savings(
    *,
    daily_gb_unfiltered: float,
    cost_per_gb_usd: float = 2.50,
    healthcheck_drop_pct: float = 0.20,
    tail_sampling_keep_pct: float = 0.12,
    debug_log_reduction_pct: float = 0.35,
) -> dict[str, float]:
    monthly_before_gb = daily_gb_unfiltered * 30.0
    monthly_before_usd = round(monthly_before_gb * cost_per_gb_usd, 2)
    # Assume 55% traces + 45% logs split
    traces_gb = monthly_before_gb * 0.55 * (1.0 - healthcheck_drop_pct) * tail_sampling_keep_pct
    logs_gb = monthly_before_gb * 0.45 * (1.0 - debug_log_reduction_pct)
    monthly_after_gb = round(traces_gb + logs_gb, 2)
    monthly_after_usd = round(monthly_after_gb * cost_per_gb_usd, 2)
    savings_usd = round(monthly_before_usd - monthly_after_usd, 2)
    savings_pct = round((savings_usd / monthly_before_usd) * 100.0, 2) if monthly_before_usd > 0 else 0.0
    return {
        "monthly_before_gb": round(monthly_before_gb, 2),
        "monthly_after_gb": monthly_after_gb,
        "monthly_before_usd": monthly_before_usd,
        "monthly_after_usd": monthly_after_usd,
        "monthly_savings_usd": savings_usd,
        "savings_pct": savings_pct,
    }
