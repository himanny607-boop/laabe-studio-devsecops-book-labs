#!/usr/bin/env python3
"""
Book287 Companion Lab -- Module 3: Zero-Latency Edge WAF, SSRF Firewall, Token-Bucket Limiter & FinOps Engine.
Provides deterministic sub-millisecond WAF rule evaluation, HMAC-SHA256 origin signing/verification,
IPv4/IPv6/IMDS SSRF egress blocking, token-bucket rate limiting, Workers/D1 FinOps cost & circuit-breaker
modeling, and an HMAC-SHA256 hash-chained tamper-evident edge security audit log.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit


def build_origin_hmac_header(raw_body: bytes, secret: str, timestamp: int) -> str:
    signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
    sig = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={sig}"


def verify_origin_hmac_header(
    raw_body: bytes,
    header_value: str,
    secret: str,
    now_ts: int,
    tolerance_seconds: int = 300,
) -> dict[str, Any]:
    if not (1 <= tolerance_seconds <= 300):
        raise ValueError("tolerance_seconds must be between 1 and 300")
    parts: dict[str, str] = {}
    for item in (header_value or "").split(","):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            parts[k.strip()] = v.strip()
    if "t" not in parts or "v1" not in parts:
        return {"verified": False, "reason": "malformed_header"}
    try:
        ts = int(parts["t"])
    except ValueError:
        return {"verified": False, "reason": "invalid_timestamp"}
    skew = abs(now_ts - ts)
    if skew > tolerance_seconds:
        return {"verified": False, "reason": "timestamp_outside_tolerance", "skew_seconds": skew}
    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, parts["v1"]):
        return {"verified": False, "reason": "signature_mismatch"}
    return {"verified": True, "reason": "ok", "skew_seconds": skew}


class EdgeSSRFGuard:
    """Strict outbound fetch() URL firewall blocking private IPv4/IPv6, loopback, link-local & cloud IMDS."""

    BLOCKED_HOSTS = frozenset(
        {
            "localhost",
            "metadata.google.internal",
            "metadata.goog",
            "instance-data",
            "169.254.169.254",
            "100.100.100.200",
            "fd00:ec2::254",
        }
    )

    def __init__(self, allowed_hosts: set[str] | list[str]) -> None:
        self.allowed_hosts = frozenset(h.strip().lower() for h in allowed_hosts if h.strip())

    def validate_url(self, url: str) -> dict[str, Any]:
        parts = urlsplit((url or "").strip())
        if parts.scheme.lower() != "https":
            return {"allowed": False, "reason": "non_https_scheme"}
        host = (parts.hostname or "").strip().lower()
        if not host:
            return {"allowed": False, "reason": "missing_host"}
        if host in self.BLOCKED_HOSTS or host.endswith(".internal") or host.endswith(".local"):
            return {"allowed": False, "reason": "blocked_internal_or_imds_host"}
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                return {"allowed": False, "reason": "blocked_non_public_ip"}
        except ValueError:
            pass
        if self.allowed_hosts and host not in self.allowed_hosts:
            return {"allowed": False, "reason": "host_not_in_allowlist"}
        return {"allowed": True, "reason": "ok", "host": host}


class ZeroLatencyWAFEngine:
    """Deterministic sub-millisecond edge WAF evaluator (IP CIDR, geo, bot-score, SQLi, XSS, traversal)."""

    SQLI_RE = re.compile(r"""(?:\bunion\s+select\b|\bor\s+1\s*=\s*1\b|['"]\s*;\s*drop\s+table\b|--\s*$)""", re.I)
    XSS_RE = re.compile(r"""(?:<script\b|javascript:|onerror\s*=|onload\s*=)""", re.I)
    TRAVERSAL_RE = re.compile(r"""(?:\.\./|\.\.\\|%2e%2e%2f|/etc/passwd)""", re.I)

    def __init__(
        self,
        *,
        blocked_cidrs: list[str] | None = None,
        blocked_countries: set[str] | None = None,
        min_bot_score: int = 30,
        max_body_bytes: int = 262144,
    ) -> None:
        self.blocked_nets = [ipaddress.ip_network(c, strict=False) for c in (blocked_cidrs or [])]
        self.blocked_countries = frozenset(c.upper() for c in (blocked_countries or set()))
        self.min_bot_score = min_bot_score
        self.max_body_bytes = max_body_bytes

    def evaluate(
        self,
        *,
        client_ip: str,
        country: str,
        method: str,
        path: str,
        query: str = "",
        body_bytes: int = 0,
        bot_score: int = 99,
        turnstile_verified: bool = False,
        jwt_verified: bool = False,
    ) -> dict[str, Any]:
        try:
            ip_obj = ipaddress.ip_address(client_ip)
        except ValueError:
            return {"action": "BLOCK", "rule": "WAF-INVALID-IP", "status_code": 400}

        for net in self.blocked_nets:
            if ip_obj.version == net.version and ip_obj in net:
                return {"action": "BLOCK", "rule": "WAF-IP-DENYLIST", "status_code": 403}

        if country.upper() in self.blocked_countries:
            return {"action": "BLOCK", "rule": "WAF-GEO-BLOCK", "status_code": 403}

        if body_bytes > self.max_body_bytes:
            return {"action": "BLOCK", "rule": "WAF-BODY-LIMIT", "status_code": 413}

        combined = f"{path}?{query}"
        if self.TRAVERSAL_RE.search(combined):
            return {"action": "BLOCK", "rule": "WAF-PATH-TRAVERSAL", "status_code": 403}
        if self.SQLI_RE.search(combined):
            return {"action": "BLOCK", "rule": "WAF-SQLI", "status_code": 403}
        if self.XSS_RE.search(combined):
            return {"action": "BLOCK", "rule": "WAF-XSS", "status_code": 403}

        if method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            if not jwt_verified and not turnstile_verified:
                if bot_score < self.min_bot_score:
                    return {"action": "CHALLENGE", "rule": "WAF-BOT-CHALLENGE", "status_code": 403}

        if bot_score < 10 and not turnstile_verified:
            return {"action": "BLOCK", "rule": "WAF-AUTOMATED-BOT", "status_code": 403}

        return {"action": "ALLOW", "rule": "WAF-PASS", "status_code": 200}


class EdgeTokenBucketLimiter:
    """Deterministic per-key token-bucket rate limiter suitable for edge PoP enforcement."""

    def __init__(self, capacity: int, refill_per_sec: float) -> None:
        if capacity <= 0 or refill_per_sec <= 0:
            raise ValueError("capacity and refill_per_sec must be > 0")
        self.capacity = float(capacity)
        self.refill_per_sec = float(refill_per_sec)
        self._state: dict[str, tuple[float, float]] = {}

    def consume(self, key: str, now_s: float, cost: float = 1.0) -> dict[str, Any]:
        if cost <= 0:
            raise ValueError("cost must be > 0")
        tokens, last_ts = self._state.get(key, (self.capacity, now_s))
        elapsed = max(0.0, now_s - last_ts)
        tokens = min(self.capacity, tokens + elapsed * self.refill_per_sec)
        if tokens >= cost:
            tokens -= cost
            self._state[key] = (tokens, now_s)
            return {"allowed": True, "remaining": int(tokens), "retry_after_s": 0.0, "status_code": 200}
        deficit = cost - tokens
        retry_after = round(deficit / self.refill_per_sec, 3)
        self._state[key] = (tokens, now_s)
        return {"allowed": False, "remaining": int(tokens), "retry_after_s": retry_after, "status_code": 429}


@dataclass(frozen=True)
class EdgeUsageMetrics:
    requests_millions: float
    avg_cpu_ms: float
    d1_rows_read_billions: float
    d1_rows_written_millions: float
    kv_reads_millions: float = 0.0
    monthly_budget_usd: float = 100.0


class WorkersD1FinOpsCalculator:
    """2027 Cloudflare Workers + D1 + KV FinOps unit-economics & circuit-breaker evaluator."""

    BASE_PLAN_USD = 5.0
    INCLUDED_REQ_M = 10.0
    INCLUDED_CPU_M_MS = 30.0
    INCLUDED_D1_READ_B = 25.0
    INCLUDED_D1_WRITE_M = 50.0
    INCLUDED_KV_READ_M = 10.0

    @classmethod
    def estimate_monthly_cost(cls, m: EdgeUsageMetrics) -> dict[str, Any]:
        if m.requests_millions < 0 or m.avg_cpu_ms < 0 or m.d1_rows_read_billions < 0 or m.d1_rows_written_millions < 0:
            raise ValueError("Usage metrics must be non-negative")
        extra_req_m = max(0.0, m.requests_millions - cls.INCLUDED_REQ_M)
        req_cost = extra_req_m * 0.30

        total_cpu_m_ms = m.requests_millions * m.avg_cpu_ms
        extra_cpu_m_ms = max(0.0, total_cpu_m_ms - cls.INCLUDED_CPU_M_MS)
        cpu_cost = extra_cpu_m_ms * 0.02

        extra_d1_read_b = max(0.0, m.d1_rows_read_billions - cls.INCLUDED_D1_READ_B)
        d1_read_cost = extra_d1_read_b * 1.00  # $0.001 per million = $1.00 per billion

        extra_d1_write_m = max(0.0, m.d1_rows_written_millions - cls.INCLUDED_D1_WRITE_M)
        d1_write_cost = extra_d1_write_m * 1.00

        extra_kv_read_m = max(0.0, m.kv_reads_millions - cls.INCLUDED_KV_READ_M)
        kv_cost = extra_kv_read_m * 0.50

        total_usd = round(cls.BASE_PLAN_USD + req_cost + cpu_cost + d1_read_cost + d1_write_cost + kv_cost, 2)
        ratio = round(total_usd / m.monthly_budget_usd, 4) if m.monthly_budget_usd > 0 else 0.0
        breaker = "TRIP_HARD" if ratio >= 1.0 else ("SOFT_ALERT" if ratio >= 0.8 else "OK")
        return {
            "base_plan_usd": cls.BASE_PLAN_USD,
            "requests_usd": round(req_cost, 2),
            "cpu_usd": round(cpu_cost, 2),
            "d1_reads_usd": round(d1_read_cost, 2),
            "d1_writes_usd": round(d1_write_cost, 2),
            "kv_reads_usd": round(kv_cost, 2),
            "total_usd": total_usd,
            "budget_utilization": ratio,
            "circuit_breaker": breaker,
        }


class EdgeAuditChain:
    """Tamper-evident HMAC-SHA256 hash-chained edge security event ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise ValueError("hmac_key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self.entries: list[dict[str, Any]] = []

    def append(self, cf_ray: str, action: str, rule: str, detail: dict[str, Any]) -> dict[str, Any]:
        prev_hash = self.entries[-1]["chain_hmac"] if self.entries else "0" * 64
        seq = len(self.entries) + 1
        payload = {
            "seq": seq,
            "cf_ray": cf_ray,
            "action": action,
            "rule": rule,
            "detail": detail,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        mac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = dict(payload)
        record["chain_hmac"] = mac
        self.entries.append(record)
        return record

    def verify_chain(self) -> dict[str, Any]:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.entries, 1):
            if rec.get("seq") != idx or rec.get("prev_hash") != expected_prev:
                return {"valid": False, "failed_seq": idx, "reason": "chain_link_broken"}
            body = {k: v for k, v in rec.items() if k != "chain_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected_mac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_mac, str(rec.get("chain_hmac", ""))):
                return {"valid": False, "failed_seq": idx, "reason": "hmac_mismatch"}
            expected_prev = expected_mac
        return {"valid": True, "entries_verified": len(self.entries)}
