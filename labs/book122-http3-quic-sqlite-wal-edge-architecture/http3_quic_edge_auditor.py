#!/usr/bin/env python3
"""
HTTP/3 QUIC & High-Throughput Edge Proxy Configuration Auditor (QUIC-001..QUIC-020).

Zero-dependency Python 3.11+ static and dynamic policy engine covering:
  - RFC 9000 (QUIC Transport), RFC 9001 (TLS 1.3 Integration), RFC 9002 (Loss/CC)
  - RFC 9114 (HTTP/3), RFC 9204 (QPACK), RFC 7838 (Alt-Svc), RFC 8470 (Early-Data / 425)
  - RFC 9460 (SVCB / HTTPS DNS RR), Linux UDP GSO/GRO & socket buffer sizing
  - Edge reverse-proxy token-bucket rate limiting, circuit breaking, and backpressure

Companion tool for Book122 (tool_87, tool_88, LS-57).
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

NON_IDEMPOTENT_METHODS: frozenset[str] = frozenset({"POST", "PUT", "DELETE", "PATCH"})
ALLOWED_TLS13_CIPHERS: frozenset[str] = frozenset(
    {
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    }
)
ALLOWED_CONGESTION_CONTROLS: frozenset[str] = frozenset({"bbr", "bbr2", "cubic", "newreno"})
MODERN_H3_PROTOCOLS: frozenset[str] = frozenset({"h3"})


@dataclass(frozen=True)
class RuleSpec:
    """Metadata descriptor for an audit rule (used by reports and SARIF 2.1.0)."""

    rule_id: str
    title: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    rfc_ref: str
    description: str
    remediation: str


@dataclass
class AuditFinding:
    """Single deterministic finding produced by an auditor."""

    rule_id: str
    severity: str
    title: str
    message: str
    remediation: str
    rfc_ref: str = ""
    artifact: str = "edge_config"
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AltSvcEntry:
    """Parsed entry from an HTTP Alt-Svc header (RFC 7838)."""

    protocol: str
    authority: str
    max_age: int | None = None
    persist: bool = False
    is_clear: bool = False


QUIC_RULE_SPECS: dict[str, RuleSpec] = {
    "QUIC-001": RuleSpec(
        rule_id="QUIC-001",
        title="0-RTT Anti-Replay Strike Register Missing or Oversized Window",
        severity="HIGH",
        rfc_ref="RFC 9001 §9.2; RFC 8446 §8",
        description="0-RTT early data requires a bounded anti-replay strike register or single-use ticket cache.",
        remediation="Enable anti_replay_enabled=true and bound strike_register_window_sec between 1 and 60 seconds.",
    ),
    "QUIC-002": RuleSpec(
        rule_id="QUIC-002",
        title="Non-Idempotent Route Permits 0-RTT Early Data",
        severity="CRITICAL",
        rfc_ref="RFC 8470 §5; RFC 9001 §9.2",
        description="Mutating HTTP methods (POST, PUT, DELETE, PATCH) must never execute under 0-RTT early data.",
        remediation="Set allow_early_data=false on mutating routes and reject Early-Data: 1 with HTTP 425 Too Early.",
    ),
    "QUIC-003": RuleSpec(
        rule_id="QUIC-003",
        title="Missing Early-Data Header Propagation or 425 Too Early Enforcement",
        severity="HIGH",
        rfc_ref="RFC 8470 §5.1–5.2",
        description="Edge proxies terminating 0-RTT must forward Early-Data: 1 and configure 425 Too Early rejection.",
        remediation="Enable forward_early_data_header=true and set reject_early_data_status=425.",
    ),
    "QUIC-004": RuleSpec(
        rule_id="QUIC-004",
        title="QUIC Anti-Amplification 3x Limit Violated",
        severity="CRITICAL",
        rfc_ref="RFC 9000 §8.1",
        description="Servers must not transmit more than 3x the bytes received from an unvalidated peer address.",
        remediation="Enforce anti_amplification_factor <= 3.0 (RFC 9000 strict ceiling).",
    ),
    "QUIC-005": RuleSpec(
        rule_id="QUIC-005",
        title="Address Validation Retry Token Disabled or Unsafe TTL",
        severity="HIGH",
        rfc_ref="RFC 9000 §8.1.2–8.1.4",
        description="Public QUIC edge listeners require Retry address validation tokens with bounded TTL.",
        remediation="Enable quic_retry_enabled=true and set retry_token_ttl_sec between 10 and 300 seconds.",
    ),
    "QUIC-006": RuleSpec(
        rule_id="QUIC-006",
        title="Invalid or Missing Alt-Svc HTTP/3 Advertisement",
        severity="MEDIUM",
        rfc_ref="RFC 7838; RFC 9114 §3.1",
        description="HTTP/1.1 and HTTP/2 responses should advertise a valid h3 Alt-Svc authority and bounded ma.",
        remediation='Set Alt-Svc to e.g. h3=":443"; ma=86400 with ma between 300 and 2592000 seconds.',
    ),
    "QUIC-007": RuleSpec(
        rule_id="QUIC-007",
        title="HTTPS DNS RR (SVCB Type 65) ALPN Inconsistency",
        severity="MEDIUM",
        rfc_ref="RFC 9460 §9",
        description="HTTPS DNS RR ALPN entries must align with Alt-Svc h3 advertisement and include h2 fallback.",
        remediation='Publish HTTPS DNS RR with alpn="h3,h2" matching the active HTTP/3 listener.',
    ),
    "QUIC-008": RuleSpec(
        rule_id="QUIC-008",
        title="QPACK Dynamic Table Capacity Exceeds Safe Memory Bound",
        severity="HIGH",
        rfc_ref="RFC 9204 §5",
        description="Oversized QPACK dynamic tables allow attackers to amplify per-connection memory pressure.",
        remediation="Set qpack_max_table_capacity <= 65536 bytes (recommended 4096 to 16384 bytes).",
    ),
    "QUIC-009": RuleSpec(
        rule_id="QUIC-009",
        title="QPACK Blocked Streams Limit Enables Head-of-Line Stall DoS",
        severity="HIGH",
        rfc_ref="RFC 9204 §2.1.2",
        description="Allowing excessive QPACK blocked streams lets peers stall HTTP/3 request decoding.",
        remediation="Set qpack_blocked_streams between 0 and 100 (recommended 16 to 64).",
    ),
    "QUIC-010": RuleSpec(
        rule_id="QUIC-010",
        title="QUIC max_idle_timeout Outside Operational Bounds",
        severity="MEDIUM",
        rfc_ref="RFC 9000 §10.1",
        description="Extremely low idle timeouts break mobile NAT sessions; excessive timeouts leak state.",
        remediation="Configure max_idle_timeout_ms between 5000 and 120000 ms (recommended 30000 ms).",
    ),
    "QUIC-011": RuleSpec(
        rule_id="QUIC-011",
        title="Unbounded QUIC Initial Concurrent Stream Limits",
        severity="HIGH",
        rfc_ref="RFC 9000 §4.6, §18.2",
        description="High initial_max_streams_bidi or initial_max_streams_uni invites rapid stream-table exhaustion.",
        remediation="Bound initial_max_streams_bidi in [1, 1024] and initial_max_streams_uni in [3, 128].",
    ),
    "QUIC-012": RuleSpec(
        rule_id="QUIC-012",
        title="QUIC Flow-Control Window Imbalance or OOM Ceiling",
        severity="MEDIUM",
        rfc_ref="RFC 9000 §4.1",
        description="Connection flow-control window must cover stream windows without exceeding safe RAM budgets.",
        remediation="Ensure 65536 <= initial_max_stream_data_bidi_remote <= initial_max_data <= 67108864.",
    ),
    "QUIC-013": RuleSpec(
        rule_id="QUIC-013",
        title="UDP GSO / GRO or SO_REUSEPORT Offload Disabled",
        severity="MEDIUM",
        rfc_ref="Linux UDP GSO; RFC 9000 Deployment Best Practice",
        description="High-throughput QUIC proxies without UDP GSO and SO_REUSEPORT suffer severe CPU bottlenecks.",
        remediation="Enable udp_gso=true and so_reuseport=true on multi-core Linux edge hosts.",
    ),
    "QUIC-014": RuleSpec(
        rule_id="QUIC-014",
        title="Kernel UDP Socket Buffers (rmem_max / wmem_max) Undersized",
        severity="HIGH",
        rfc_ref="RFC 9002; Linux net.core.rmem_max / wmem_max",
        description="Default 212 KiB Linux UDP buffers trigger silent packet drops during QUIC slow-start bursts.",
        remediation="Raise net_core_rmem_max and net_core_wmem_max to >= 2621440 bytes (recommended 7.5–16 MiB).",
    ),
    "QUIC-015": RuleSpec(
        rule_id="QUIC-015",
        title="TLS 1.3 Version or AEAD Cipher Suite Violation",
        severity="HIGH",
        rfc_ref="RFC 9001 §4.2, §5.3",
        description="QUIC strictly requires TLS 1.3 and RFC 8446 AEAD cipher suites.",
        remediation="Set tls_min_version='1.3' and restrict tls_ciphers to TLS 1.3 AEAD suites.",
    ),
    "QUIC-016": RuleSpec(
        rule_id="QUIC-016",
        title="TLS Session Ticket Key Rotation Missing or Stale",
        severity="HIGH",
        rfc_ref="RFC 8446 §4.6.1; RFC 9001 §9.2",
        description="Static or long-lived session ticket encryption keys erode forward secrecy and widen replay windows.",
        remediation="Rotate STEK keys at least every 24 hours (session_ticket_rotation_hours <= 24, ideally <= 6).",
    ),
    "QUIC-017": RuleSpec(
        rule_id="QUIC-017",
        title="Congestion Controller or UDP Payload MTU Misconfigured",
        severity="MEDIUM",
        rfc_ref="RFC 9002 §7; RFC 9000 §14.1",
        description="QUIC requires a valid congestion controller and RFC 9000 compliant UDP payload bounds.",
        remediation="Use bbr/bbr2/cubic, keep initial_max_udp_payload_size in [1200, 1472], and enable DPLPMTUD if > 1200.",
    ),
    "QUIC-018": RuleSpec(
        rule_id="QUIC-018",
        title="Active Connection ID Limit Unsafe for Migration or State Caps",
        severity="MEDIUM",
        rfc_ref="RFC 9000 §5.1, §18.2",
        description="active_connection_id_limit must be in [2, 8] unless active migration is explicitly disabled.",
        remediation="Set active_connection_id_limit between 2 and 8 (recommended 4).",
    ),
    "QUIC-019": RuleSpec(
        rule_id="QUIC-019",
        title="Edge Token-Bucket Rate Limiter Missing or Burst Ratio Excessive",
        severity="HIGH",
        rfc_ref="Edge DoS Protection Engineering Standard",
        description="High-throughput QUIC edges require deterministic token-bucket rate limiting with bounded burst.",
        remediation="Set rate_limit_rps > 0 and rate_limit_burst <= rate_limit_rps * 5.",
    ),
    "QUIC-020": RuleSpec(
        rule_id="QUIC-020",
        title="Upstream Circuit Breaker or Backpressure Queue Unbounded",
        severity="HIGH",
        rfc_ref="Edge Backpressure & Overload Control Standard",
        description="Unbounded upstream queues or missing circuit breakers cause memory exhaustion under origin slowdown.",
        remediation="Set upstream_max_inflight <= 10000, upstream_queue_max <= 2000, upstream_timeout_ms in [100, 30000], and circuit_breaker_error_threshold in [0.05, 0.50].",
    ),
}


def parse_alt_svc(header_value: str) -> list[AltSvcEntry]:
    """Parse an RFC 7838 Alt-Svc HTTP header value into structured AltSvcEntry objects."""
    if not header_value or not header_value.strip():
        return []
    stripped = header_value.strip()
    if stripped.lower() == "clear":
        return [AltSvcEntry(protocol="clear", authority="", is_clear=True)]

    entries: list[AltSvcEntry] = []
    # Split on commas outside quotes
    parts: list[str] = []
    current: list[str] = []
    in_quotes = False
    for ch in stripped:
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
        elif ch == "," and not in_quotes:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    if current:
        parts.append("".join(current).strip())

    for part in parts:
        if not part:
            continue
        segments = [seg.strip() for seg in part.split(";") if seg.strip()]
        if not segments or "=" not in segments[0]:
            continue
        proto, raw_auth = segments[0].split("=", 1)
        proto = proto.strip()
        auth = raw_auth.strip()
        if len(auth) >= 2 and auth[0] == '"' and auth[-1] == '"':
            auth = auth[1:-1]
        max_age: int | None = None
        persist = False
        for param in segments[1:]:
            if "=" not in param:
                continue
            k, v = param.split("=", 1)
            k = k.strip().lower()
            v = v.strip().strip('"')
            if k == "ma":
                try:
                    max_age = int(v)
                except ValueError:
                    max_age = -1
            elif k == "persist":
                persist = v == "1"
        entries.append(
            AltSvcEntry(
                protocol=proto,
                authority=auth,
                max_age=max_age,
                persist=persist,
                is_clear=False,
            )
        )
    return entries


class TokenBucketSimulator:
    """Deterministic zero-dependency token-bucket rate limiter simulator."""

    def __init__(self, rate_per_sec: float, burst_capacity: float) -> None:
        if rate_per_sec <= 0 or burst_capacity <= 0:
            raise ValueError("rate_per_sec and burst_capacity must be positive")
        self.rate_per_sec = float(rate_per_sec)
        self.burst_capacity = float(burst_capacity)
        self.tokens = float(burst_capacity)
        self.last_ts = 0.0

    def allow(self, timestamp_sec: float, cost: float = 1.0) -> bool:
        if timestamp_sec < self.last_ts:
            raise ValueError("Timestamps must be monotonically non-decreasing")
        elapsed = timestamp_sec - self.last_ts
        self.tokens = min(self.burst_capacity, self.tokens + elapsed * self.rate_per_sec)
        self.last_ts = timestamp_sec
        if self.tokens >= cost:
            self.tokens -= cost
            return True
        return False

    def simulate_burst(self, arrivals_sec: list[float]) -> dict[str, Any]:
        allowed = 0
        rejected = 0
        for ts in arrivals_sec:
            if self.allow(ts):
                allowed += 1
            else:
                rejected += 1
        total = allowed + rejected
        return {
            "total": total,
            "allowed": allowed,
            "rejected": rejected,
            "rejection_ratio": round(rejected / total, 6) if total else 0.0,
            "remaining_tokens": round(self.tokens, 4),
        }


class EdgeBackpressureModel:
    """Models upstream circuit-breaker trip conditions and Little's Law queue bounds."""

    def __init__(
        self,
        max_inflight: int,
        queue_max: int,
        timeout_ms: int,
        error_threshold: float,
    ) -> None:
        self.max_inflight = max_inflight
        self.queue_max = queue_max
        self.timeout_ms = timeout_ms
        self.error_threshold = error_threshold

    def should_open_circuit(self, total_requests: int, failed_requests: int, min_samples: int = 20) -> bool:
        if total_requests < min_samples or total_requests <= 0:
            return False
        return (failed_requests / total_requests) >= self.error_threshold

    def max_sustainable_rps(self, origin_p99_ms: float) -> float:
        if origin_p99_ms <= 0:
            return float("inf")
        return round((self.max_inflight * 1000.0) / origin_p99_ms, 2)


def _coerce_scalar(value: str) -> Any:
    val = value.strip()
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low in {"true", "on", "yes"}:
        return True
    if low in {"false", "off", "no"}:
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_coerce_scalar(item) for item in inner.split(",")]
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        return val


def _parse_toml_subset(raw_text: str) -> dict[str, Any]:
    """Zero-dependency flat/sectioned TOML-subset parser for edge configs."""
    config: dict[str, Any] = {}
    current_section: str | None = None
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip trailing comment outside quotes
        if "#" in line:
            in_q = False
            out: list[str] = []
            for ch in line:
                if ch == '"':
                    in_q = not in_q
                if ch == "#" and not in_q:
                    break
                out.append(ch)
            line = "".join(out).strip()
        if line.startswith("[") and line.endswith("]"):
            current_section = line[1:-1].strip()
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            key = key.strip()
            parsed_val = _coerce_scalar(val)
            if current_section and key not in config:
                config[key] = parsed_val
                config.setdefault(current_section, {})
                if isinstance(config[current_section], dict):
                    config[current_section][key] = parsed_val
            else:
                config[key] = parsed_val
    return config


def _parse_nginx_directives(raw_text: str) -> dict[str, Any]:
    """Parse common Nginx HTTP/3 QUIC directives into the normalized audit schema."""
    cfg: dict[str, Any] = {
        "routes": [],
        "tls_ciphers": list(ALLOWED_TLS13_CIPHERS),
    }
    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].strip().rstrip(";").strip()
        if not line:
            continue
        if line.startswith("listen ") and "quic" in line:
            cfg["http3_enabled"] = True
            if "reuseport" in line:
                cfg["so_reuseport"] = True
        elif line.startswith("ssl_early_data "):
            cfg["early_data_enabled"] = line.split()[-1].lower() == "on"
        elif line.startswith("quic_retry "):
            cfg["quic_retry_enabled"] = line.split()[-1].lower() == "on"
        elif line.startswith("quic_gso "):
            cfg["udp_gso"] = line.split()[-1].lower() == "on"
        elif line.startswith("ssl_protocols "):
            protos = line.split()[1:]
            if "TLSv1.3" in protos and len(protos) == 1:
                cfg["tls_min_version"] = "1.3"
            elif "TLSv1.2" in protos:
                cfg["tls_min_version"] = "1.2"
            else:
                cfg["tls_min_version"] = protos[0] if protos else "unknown"
        elif line.startswith("add_header Alt-Svc "):
            m = re.search(r"add_header\s+Alt-Svc\s+'([^']+)'|add_header\s+Alt-Svc\s+\"([^\"]+)\"", line)
            if m:
                cfg["alt_svc_header"] = m.group(1) or m.group(2)
        elif line.startswith("proxy_set_header Early-Data "):
            cfg["forward_early_data_header"] = True
        elif line.startswith("http3_max_concurrent_streams "):
            try:
                cfg["initial_max_streams_bidi"] = int(line.split()[-1])
            except ValueError:
                pass
        elif line.startswith("quic_active_connection_id_limit "):
            try:
                cfg["active_connection_id_limit"] = int(line.split()[-1])
            except ValueError:
                pass
        elif line.startswith("keepalive_timeout ") or line.startswith("quic_idle_timeout "):
            token = line.split()[-1]
            if token.endswith("ms"):
                cfg["max_idle_timeout_ms"] = int(token[:-2])
            elif token.endswith("s"):
                cfg["max_idle_timeout_ms"] = int(token[:-1]) * 1000
    return cfg


def parse_edge_config(raw_text: str, fmt: str = "auto") -> dict[str, Any]:
    """Parse JSON, TOML-subset, or Nginx-style QUIC/HTTP3 edge configuration text."""
    stripped = raw_text.strip()
    if not stripped:
        raise ValueError("Empty edge configuration input")

    detected = fmt.lower()
    if detected == "auto":
        if stripped.startswith("{"):
            detected = "json"
        elif any(
            kw in stripped
            for kw in ("listen ", "ssl_early_data ", "quic_retry ", "add_header Alt-Svc", "quic_gso ")
        ):
            detected = "nginx"
        else:
            detected = "toml"

    if detected == "json":
        data = json.loads(stripped)
        if not isinstance(data, dict):
            raise ValueError("JSON edge config root must be an object")
        return data
    if detected == "nginx":
        return _parse_nginx_directives(stripped)
    if detected == "toml":
        return _parse_toml_subset(stripped)
    raise ValueError(f"Unsupported edge config format: {fmt}")


def make_compliant_edge_config() -> dict[str, Any]:
    """Return a production-hardened HTTP/3 QUIC edge configuration passing QUIC-001..QUIC-020."""
    return {
        "http3_enabled": True,
        "early_data_enabled": True,
        "anti_replay_enabled": True,
        "strike_register_window_sec": 30,
        "forward_early_data_header": True,
        "reject_early_data_status": 425,
        "routes": [
            {"path": "/api/v1/catalog", "methods": ["GET", "HEAD"], "allow_early_data": True},
            {"path": "/api/v1/orders", "methods": ["POST", "PUT", "DELETE"], "allow_early_data": False, "reject_early_data_status": 425},
            {"path": "/api/v1/profile", "methods": ["PATCH"], "allow_early_data": False, "reject_early_data_status": 425},
        ],
        "anti_amplification_factor": 3.0,
        "quic_retry_enabled": True,
        "retry_token_ttl_sec": 60,
        "alt_svc_header": 'h3=":443"; ma=86400',
        "https_dns_rr_alpn": ["h3", "h2"],
        "qpack_max_table_capacity": 16384,
        "qpack_blocked_streams": 32,
        "max_idle_timeout_ms": 30000,
        "initial_max_streams_bidi": 128,
        "initial_max_streams_uni": 16,
        "initial_max_data": 10485760,
        "initial_max_stream_data_bidi_remote": 1048576,
        "udp_gso": True,
        "so_reuseport": True,
        "net_core_rmem_max": 7500000,
        "net_core_wmem_max": 7500000,
        "tls_min_version": "1.3",
        "tls_ciphers": [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ],
        "session_ticket_rotation_hours": 6,
        "congestion_control": "bbr",
        "initial_max_udp_payload_size": 1350,
        "dplpmtud_enabled": True,
        "active_connection_id_limit": 4,
        "disable_active_migration": False,
        "rate_limit_rps": 20000,
        "rate_limit_burst": 40000,
        "upstream_max_inflight": 256,
        "upstream_queue_max": 512,
        "upstream_timeout_ms": 5000,
        "circuit_breaker_error_threshold": 0.25,
        "edge_max_retries": 1,
        "edge_write_concurrency": 16,
    }


def _emit(rule_id: str, message: str, artifact: str, evidence: dict[str, Any]) -> AuditFinding:
    spec = QUIC_RULE_SPECS[rule_id]
    return AuditFinding(
        rule_id=spec.rule_id,
        severity=spec.severity,
        title=spec.title,
        message=message,
        remediation=spec.remediation,
        rfc_ref=spec.rfc_ref,
        artifact=artifact,
        evidence=evidence,
    )


def audit_http3_edge_config(
    config: dict[str, Any],
    artifact_name: str = "edge_config.json",
) -> list[AuditFinding]:
    """Run all 20 deterministic HTTP/3 & QUIC edge rules (QUIC-001..QUIC-020)."""
    findings: list[AuditFinding] = []

    early_data = bool(config.get("early_data_enabled", False))

    # QUIC-001: 0-RTT Anti-Replay Strike Register
    if early_data:
        anti_replay = bool(config.get("anti_replay_enabled", False))
        window = config.get("strike_register_window_sec", 0)
        if not anti_replay or not isinstance(window, (int, float)) or window <= 0 or window > 60:
            findings.append(
                _emit(
                    "QUIC-001",
                    f"0-RTT enabled without valid anti-replay strike register (anti_replay_enabled={anti_replay}, window={window}s).",
                    artifact_name,
                    {"anti_replay_enabled": anti_replay, "strike_register_window_sec": window},
                )
            )

    # QUIC-002: Non-idempotent route allows 0-RTT Early Data
    routes = config.get("routes", [])
    if isinstance(routes, list):
        bad_routes: list[dict[str, Any]] = []
        for route in routes:
            if not isinstance(route, dict):
                continue
            methods = {str(m).upper() for m in route.get("methods", [])}
            mutating = sorted(methods & NON_IDEMPOTENT_METHODS)
            if not mutating:
                continue
            route_early = bool(route.get("allow_early_data", False))
            reject_status = route.get("reject_early_data_status", config.get("reject_early_data_status", 425))
            if route_early or (early_data and reject_status != 425):
                bad_routes.append(
                    {
                        "path": route.get("path", "<unknown>"),
                        "mutating_methods": mutating,
                        "allow_early_data": route_early,
                        "reject_early_data_status": reject_status,
                    }
                )
        if bad_routes:
            findings.append(
                _emit(
                    "QUIC-002",
                    f"{len(bad_routes)} non-idempotent route(s) permit 0-RTT early data or omit HTTP 425 rejection.",
                    artifact_name,
                    {"violating_routes": bad_routes},
                )
            )

    # QUIC-003: Missing Early-Data header forwarding or 425 policy
    if early_data:
        fwd = bool(config.get("forward_early_data_header", False))
        status = config.get("reject_early_data_status")
        if not fwd or status != 425:
            findings.append(
                _emit(
                    "QUIC-003",
                    f"0-RTT proxy must forward Early-Data: 1 and enforce 425 Too Early (forward={fwd}, status={status}).",
                    artifact_name,
                    {"forward_early_data_header": fwd, "reject_early_data_status": status},
                )
            )

    # QUIC-004: Anti-Amplification 3x limit
    amp = config.get("anti_amplification_factor", 3.0)
    if not isinstance(amp, (int, float)) or amp <= 0 or amp > 3.0:
        findings.append(
            _emit(
                "QUIC-004",
                f"Unvalidated peer amplification factor {amp}x exceeds RFC 9000 mandatory 3.0x limit.",
                artifact_name,
                {"anti_amplification_factor": amp},
            )
        )

    # QUIC-005: Address validation Retry token
    retry_enabled = bool(config.get("quic_retry_enabled", False))
    retry_ttl = config.get("retry_token_ttl_sec", 0)
    if not retry_enabled or not isinstance(retry_ttl, (int, float)) or not (10 <= retry_ttl <= 300):
        findings.append(
            _emit(
                "QUIC-005",
                f"QUIC Retry address validation disabled or token TTL out of [10, 300]s (enabled={retry_enabled}, ttl={retry_ttl}s).",
                artifact_name,
                {"quic_retry_enabled": retry_enabled, "retry_token_ttl_sec": retry_ttl},
            )
        )

    # QUIC-006: Alt-Svc header validation
    alt_svc_raw = str(config.get("alt_svc_header", ""))
    parsed_alt = parse_alt_svc(alt_svc_raw)
    valid_h3_entries = [
        e
        for e in parsed_alt
        if e.protocol in MODERN_H3_PROTOCOLS
        and e.authority
        and ":" in e.authority
        and e.max_age is not None
        and 300 <= e.max_age <= 2592000
    ]
    if not valid_h3_entries:
        findings.append(
            _emit(
                "QUIC-006",
                f"Alt-Svc header '{alt_svc_raw}' lacks a valid RFC 9114 h3 authority with ma in [300, 2592000].",
                artifact_name,
                {"alt_svc_header": alt_svc_raw, "parsed_count": len(parsed_alt)},
            )
        )

    # QUIC-007: HTTPS DNS RR (SVCB) consistency
    dns_alpn = config.get("https_dns_rr_alpn")
    if dns_alpn is not None:
        alpn_list = [str(x).lower() for x in dns_alpn] if isinstance(dns_alpn, list) else []
        if "h3" not in alpn_list or "h2" not in alpn_list:
            findings.append(
                _emit(
                    "QUIC-007",
                    f"HTTPS DNS RR ALPN list {alpn_list} must advertise both 'h3' and fallback 'h2'.",
                    artifact_name,
                    {"https_dns_rr_alpn": alpn_list},
                )
            )
    else:
        findings.append(
            _emit(
                "QUIC-007",
                "HTTPS DNS RR (SVCB Type 65) ALPN configuration is missing; clients incur extra 1-RTT Alt-Svc discovery.",
                artifact_name,
                {"https_dns_rr_alpn": None},
            )
        )

    # QUIC-008: QPACK dynamic table capacity
    qpack_table = config.get("qpack_max_table_capacity", -1)
    if not isinstance(qpack_table, int) or qpack_table < 0 or qpack_table > 65536:
        findings.append(
            _emit(
                "QUIC-008",
                f"QPACK dynamic table capacity {qpack_table} bytes is negative or exceeds 65536-byte DoS ceiling.",
                artifact_name,
                {"qpack_max_table_capacity": qpack_table},
            )
        )

    # QUIC-009: QPACK blocked streams
    qpack_blocked = config.get("qpack_blocked_streams", -1)
    if not isinstance(qpack_blocked, int) or qpack_blocked < 0 or qpack_blocked > 100:
        findings.append(
            _emit(
                "QUIC-009",
                f"QPACK blocked streams limit {qpack_blocked} exceeds safe ceiling of 100 (or is invalid).",
                artifact_name,
                {"qpack_blocked_streams": qpack_blocked},
            )
        )

    # QUIC-010: max_idle_timeout_ms
    idle_ms = config.get("max_idle_timeout_ms", 0)
    if not isinstance(idle_ms, (int, float)) or not (5000 <= idle_ms <= 120000):
        findings.append(
            _emit(
                "QUIC-010",
                f"QUIC max_idle_timeout_ms={idle_ms} ms is outside safe operational range [5000, 120000] ms.",
                artifact_name,
                {"max_idle_timeout_ms": idle_ms},
            )
        )

    # QUIC-011: initial_max_streams_bidi / uni
    bidi = config.get("initial_max_streams_bidi", 0)
    uni = config.get("initial_max_streams_uni", 0)
    if (
        not isinstance(bidi, int)
        or not isinstance(uni, int)
        or not (1 <= bidi <= 1024)
        or not (3 <= uni <= 128)
    ):
        findings.append(
            _emit(
                "QUIC-011",
                f"QUIC stream limits out of bounds (bidi={bidi} not in [1,1024] or uni={uni} not in [3,128]).",
                artifact_name,
                {"initial_max_streams_bidi": bidi, "initial_max_streams_uni": uni},
            )
        )

    # QUIC-012: Flow-control windows
    max_data = config.get("initial_max_data", 0)
    max_stream_data = config.get("initial_max_stream_data_bidi_remote", 0)
    if (
        not isinstance(max_data, int)
        or not isinstance(max_stream_data, int)
        or max_stream_data < 65536
        or max_data < max_stream_data
        or max_data > 67108864
    ):
        findings.append(
            _emit(
                "QUIC-012",
                f"QUIC flow-control windows imbalanced (initial_max_data={max_data}, stream_data={max_stream_data}).",
                artifact_name,
                {
                    "initial_max_data": max_data,
                    "initial_max_stream_data_bidi_remote": max_stream_data,
                },
            )
        )

    # QUIC-013: UDP GSO & SO_REUSEPORT
    udp_gso = bool(config.get("udp_gso", False))
    reuseport = bool(config.get("so_reuseport", False))
    if not udp_gso or not reuseport:
        findings.append(
            _emit(
                "QUIC-013",
                f"Kernel UDP fast-path offloads incomplete (udp_gso={udp_gso}, so_reuseport={reuseport}).",
                artifact_name,
                {"udp_gso": udp_gso, "so_reuseport": reuseport},
            )
        )

    # QUIC-014: Kernel rmem_max / wmem_max
    rmem = config.get("net_core_rmem_max", 0)
    wmem = config.get("net_core_wmem_max", 0)
    min_buf = 2621440  # 2.5 MiB minimum
    if not isinstance(rmem, int) or not isinstance(wmem, int) or rmem < min_buf or wmem < min_buf:
        findings.append(
            _emit(
                "QUIC-014",
                f"Kernel UDP buffers undersized (rmem_max={rmem}, wmem_max={wmem}; minimum {min_buf} bytes).",
                artifact_name,
                {"net_core_rmem_max": rmem, "net_core_wmem_max": wmem},
            )
        )

    # QUIC-015: TLS 1.3 & AEAD ciphers
    tls_ver = str(config.get("tls_min_version", ""))
    ciphers = config.get("tls_ciphers", [])
    invalid_ciphers = [c for c in ciphers if c not in ALLOWED_TLS13_CIPHERS] if isinstance(ciphers, list) else ["<invalid>"]
    if tls_ver != "1.3" or not ciphers or invalid_ciphers:
        findings.append(
            _emit(
                "QUIC-015",
                f"TLS configuration non-compliant for QUIC (tls_min_version={tls_ver}, invalid_ciphers={invalid_ciphers}).",
                artifact_name,
                {"tls_min_version": tls_ver, "tls_ciphers": ciphers, "invalid_ciphers": invalid_ciphers},
            )
        )

    # QUIC-016: Session ticket rotation
    stek_hours = config.get("session_ticket_rotation_hours", 0)
    if not isinstance(stek_hours, (int, float)) or stek_hours <= 0 or stek_hours > 24:
        findings.append(
            _emit(
                "QUIC-016",
                f"TLS session ticket key rotation interval {stek_hours}h is missing or exceeds 24h ceiling.",
                artifact_name,
                {"session_ticket_rotation_hours": stek_hours},
            )
        )

    # QUIC-017: Congestion control & UDP payload size / DPLPMTUD
    cc = str(config.get("congestion_control", "")).lower()
    mtu = config.get("initial_max_udp_payload_size", 0)
    dplpmtud = bool(config.get("dplpmtud_enabled", False))
    mtu_bad = not isinstance(mtu, int) or not (1200 <= mtu <= 1472) or (mtu > 1200 and not dplpmtud)
    if cc not in ALLOWED_CONGESTION_CONTROLS or mtu_bad:
        findings.append(
            _emit(
                "QUIC-017",
                f"Congestion control or MTU discovery invalid (cc='{cc}', payload={mtu}, dplpmtud={dplpmtud}).",
                artifact_name,
                {
                    "congestion_control": cc,
                    "initial_max_udp_payload_size": mtu,
                    "dplpmtud_enabled": dplpmtud,
                },
            )
        )

    # QUIC-018: Connection migration / active_connection_id_limit
    cid_limit = config.get("active_connection_id_limit", 0)
    disable_mig = bool(config.get("disable_active_migration", False))
    if not isinstance(cid_limit, int) or cid_limit > 8 or (not disable_mig and cid_limit < 2) or cid_limit < 1:
        findings.append(
            _emit(
                "QUIC-018",
                f"active_connection_id_limit={cid_limit} invalid (disable_active_migration={disable_mig}).",
                artifact_name,
                {"active_connection_id_limit": cid_limit, "disable_active_migration": disable_mig},
            )
        )

    # QUIC-019: Token-bucket rate limiter
    rps = config.get("rate_limit_rps", 0)
    burst = config.get("rate_limit_burst", 0)
    if (
        not isinstance(rps, (int, float))
        or not isinstance(burst, (int, float))
        or rps <= 0
        or burst <= 0
        or burst > rps * 5
    ):
        findings.append(
            _emit(
                "QUIC-019",
                f"Edge rate limiter missing or burst exceeds 5x RPS (rps={rps}, burst={burst}).",
                artifact_name,
                {"rate_limit_rps": rps, "rate_limit_burst": burst},
            )
        )

    # QUIC-020: Upstream circuit breaker & backpressure queue
    inflight = config.get("upstream_max_inflight", 0)
    qmax = config.get("upstream_queue_max", 0)
    timeout_ms = config.get("upstream_timeout_ms", 0)
    cb_err = config.get("circuit_breaker_error_threshold", 0.0)
    if (
        not isinstance(inflight, int)
        or not (1 <= inflight <= 10000)
        or not isinstance(qmax, int)
        or not (0 <= qmax <= 2000)
        or not isinstance(timeout_ms, (int, float))
        or not (100 <= timeout_ms <= 30000)
        or not isinstance(cb_err, (int, float))
        or not (0.05 <= cb_err <= 0.50)
    ):
        findings.append(
            _emit(
                "QUIC-020",
                (
                    f"Upstream backpressure/circuit-breaker bounds unsafe "
                    f"(inflight={inflight}, queue={qmax}, timeout_ms={timeout_ms}, cb_err={cb_err})."
                ),
                artifact_name,
                {
                    "upstream_max_inflight": inflight,
                    "upstream_queue_max": qmax,
                    "upstream_timeout_ms": timeout_ms,
                    "circuit_breaker_error_threshold": cb_err,
                },
            )
        )

    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit HTTP/3 QUIC edge proxy configs against QUIC-001..QUIC-020."
    )
    parser.add_argument("--config", type=Path, help="Path to JSON, TOML, or Nginx edge config file.")
    parser.add_argument("--format", choices=["auto", "json", "toml", "nginx"], default="auto")
    parser.add_argument("--emit-compliant", action="store_true", help="Print a compliant JSON template.")
    args = parser.parse_args(argv)

    if args.emit_compliant:
        print(json.dumps(make_compliant_edge_config(), indent=2))
        return 0

    if not args.config or not args.config.exists():
        print("ERROR: --config path is required and must exist.", file=sys.stderr)
        return 2

    try:
        cfg = parse_edge_config(args.config.read_text(encoding="utf-8"), fmt=args.format)
    except Exception as exc:
        print(f"ERROR: Failed to parse edge config: {exc}", file=sys.stderr)
        return 2

    findings = audit_http3_edge_config(cfg, artifact_name=args.config.name)
    report = {
        "engine": "http3_quic_edge_auditor",
        "rules_evaluated": len(QUIC_RULE_SPECS),
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    print(json.dumps(report, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
