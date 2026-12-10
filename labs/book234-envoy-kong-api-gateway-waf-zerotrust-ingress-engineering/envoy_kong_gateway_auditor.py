#!/usr/bin/env python3
"""
Envoy Proxy & Kong API Gateway Security Auditor + Token-Bucket Burst Calculator.

Zero-dependency Python 3 standard-library auditor implementing 15 deterministic
gateway hardening rules (EKG-001 through EKG-015) aligned with Laabe Studio
LS-141 (API Gateway & Cloud WAF Policy Guard Pro) and interactive calculator
tool_311 (Envoy/Kong API Gateway Rate Limit & Burst Calculator).

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 -B envoy_kong_gateway_auditor.py \
        --config gateway.json --fail-on HIGH --json
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

WEAK_TLS_VERSIONS = {"TLSv1_0", "TLSv1_1", "TLS1.0", "TLS1.1", "SSLv3", "TLS_AUTO"}
WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ADH", "AECDH", "CBC")
NON_LOOPBACK_BIND_HOSTS = {"0.0.0.0", "::", "*", ""}
SENSITIVE_LOG_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "EKG-001": {
        "title": "Plaintext HTTP Listener Without HTTPS Redirect or TLS Termination",
        "severity": "CRITICAL",
        "cwe": "CWE-319",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW001",
        "remediation": (
            "Enforce TLS 1.2/1.3 termination via DownstreamTlsContext on Envoy listeners or "
            "configure https_redirect_status_code=301/308 on Kong routes."
        ),
    },
    "EKG-002": {
        "title": "Weak TLS Protocol Version or Deprecated Cipher Suite Enabled",
        "severity": "HIGH",
        "cwe": "CWE-327",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW002",
        "remediation": (
            "Set tls_minimum_protocol_version to TLSv1_2 or TLSv1_3 and restrict cipher suites "
            "exclusively to AEAD ECDHE ciphers (AES-GCM / CHACHA20-POLY1305)."
        ),
    },
    "EKG-003": {
        "title": "Upstream mTLS Missing or Disabled on Sensitive Service Cluster",
        "severity": "CRITICAL",
        "cwe": "CWE-295",
        "owasp_api": "API2:2023",
        "ls141_ref": "GW003",
        "remediation": (
            "Configure Envoy UpstreamTlsContext with tls_certificates (client cert + key) and "
            "validation_context, or attach client_certificate + tls_verify=true in Kong."
        ),
    },
    "EKG-004": {
        "title": "Upstream TLS Missing SAN Pinning (Subject Alternative Name Verification)",
        "severity": "CRITICAL",
        "cwe": "CWE-297",
        "owasp_api": "API2:2023",
        "ls141_ref": "GW004",
        "remediation": (
            "Pin upstream identities with match_typed_subject_alt_names (SPIFFE URI or exact DNS SAN) "
            "in Envoy or verify_host/ca_certificates scoping in Kong."
        ),
    },
    "EKG-005": {
        "title": "Unsafe Path Normalization Enabling ACL and Routing Traversal Bypass",
        "severity": "CRITICAL",
        "cwe": "CWE-22",
        "owasp_api": "API5:2023",
        "ls141_ref": "GW005",
        "remediation": (
            "Enable normalize_path=true, merge_slashes=true, and set "
            "path_with_escaped_slashes_action to UNESCAPE_AND_REDIRECT or REJECT_REQUEST."
        ),
    },
    "EKG-006": {
        "title": "Untrusted X-Forwarded-For (XFF) Boundary Allowing Client IP Spoofing",
        "severity": "HIGH",
        "cwe": "CWE-290",
        "owasp_api": "API4:2023",
        "ls141_ref": "GW006",
        "remediation": (
            "Set use_remote_address=true with exact xff_num_trusted_hops matching upstream proxy "
            "count, disable skip_xff_append, and never set Kong trusted_ips to 0.0.0.0/0."
        ),
    },
    "EKG-007": {
        "title": "Gateway Admin Interface Exposed on Non-Loopback Network or Without Auth",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "owasp_api": "API5:2023",
        "ls141_ref": "GW007",
        "remediation": (
            "Bind Envoy admin exclusively to 127.0.0.1 and protect Kong Admin API behind "
            "loopback/private mTLS + RBAC authentication."
        ),
    },
    "EKG-008": {
        "title": "Missing Edge/Route Rate Limiting on Public API Surface",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "owasp_api": "API4:2023",
        "ls141_ref": "GW008",
        "remediation": (
            "Attach Envoy local_rate_limit / global ratelimit filters or Kong rate-limiting "
            "plugins to every external-facing route with explicit burst ceilings."
        ),
    },
    "EKG-009": {
        "title": "Unbounded Token-Bucket Burst Multiplier Risking Downstream Amplification",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "owasp_api": "API4:2023",
        "ls141_ref": "GW009",
        "remediation": (
            "Keep burst-to-sustained-RPS ratio <= 5.0x (max_tokens / fill_rate_per_sec) and "
            "validate concurrency curves using tool_311 before production rollout."
        ),
    },
    "EKG-010": {
        "title": "Missing Upstream Circuit Breaker Thresholds or Excessive Retry Amplification",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "owasp_api": "API4:2023",
        "ls141_ref": "GW010",
        "remediation": (
            "Define finite circuit_breakers thresholds (max_connections, max_pending_requests, "
            "max_requests, max_retries <= 3) and cap Kong retries <= 3."
        ),
    },
    "EKG-011": {
        "title": "Missing or Unbounded Request and Stream Idle Timeouts (Slowloris Exposure)",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "owasp_api": "API4:2023",
        "ls141_ref": "GW011",
        "remediation": (
            "Configure bounded route timeouts (<= 60s), stream_idle_timeout (<= 30s), and "
            "request_headers_timeout (<= 15s) to neutralize slow-rate exhaustion."
        ),
    },
    "EKG-012": {
        "title": "Missing Upstream Outlier Detection or Passive Health Checking",
        "severity": "MEDIUM",
        "cwe": "CWE-755",
        "owasp_api": "API10:2023",
        "ls141_ref": "GW012",
        "remediation": (
            "Enable Envoy outlier_detection (consecutive_5xx, base_ejection_time, "
            "max_ejection_percent <= 50) or Kong passive healthchecks."
        ),
    },
    "EKG-013": {
        "title": "Overly Permissive Wildcard CORS Policy With Credentials Enabled",
        "severity": "HIGH",
        "cwe": "CWE-942",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW013",
        "remediation": (
            "Replace wildcard '*' CORS origins with explicit origin allowlists and never "
            "combine wildcard/reflected origins with allow_credentials=true."
        ),
    },
    "EKG-014": {
        "title": "Gateway Server Banner or Internal Diagnostic Header Leakage",
        "severity": "MEDIUM",
        "cwe": "CWE-200",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW014",
        "remediation": (
            "Set server_header_transformation=PASS_THROUGH or strip Server/X-Powered-By/"
            "x-envoy-upstream-service-time headers via response_headers_to_remove."
        ),
    },
    "EKG-015": {
        "title": "Missing Structured Access Logging or Unredacted Credential Headers in Telemetry",
        "severity": "HIGH",
        "cwe": "CWE-532",
        "owasp_api": "API8:2023",
        "ls141_ref": "GW015",
        "remediation": (
            "Enable JSON structured access logs with request_id and upstream status while "
            "redacting Authorization, Cookie, and X-API-Key fields before emission."
        ),
    },
}


@dataclasses.dataclass(frozen=True)
class GatewayFinding:
    """Single deterministic audit finding produced by the Envoy/Kong auditor."""

    rule_id: str
    severity: str
    title: str
    resource: str
    message: str
    remediation: str
    cwe: str
    owasp_api: str
    ls141_ref: str
    evidence: Dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class TokenBucketBurstReport:
    """Deterministic capacity and burst-amplification report (aligned with tool_311)."""

    sustained_rps: float
    burst_tokens: int
    fill_interval_sec: float
    tokens_per_fill: int
    spike_rps: float
    spike_duration_sec: float
    downstream_max_rps: float
    burst_multiplier: float
    total_incoming_requests: int
    accepted_requests: int
    rejected_requests: int
    rejection_rate_pct: float
    peak_forwarded_rps: float
    downstream_utilization_pct: float
    downstream_overload: bool
    queue_drain_seconds: float
    risk_tier: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def compute_token_bucket_burst(
    tokens_per_fill: int,
    fill_interval_sec: float,
    max_tokens: int,
    spike_rps: float,
    spike_duration_sec: float,
    downstream_max_rps: float,
    retry_multiplier: float = 1.0,
) -> TokenBucketBurstReport:
    """
    Model Envoy local/global token-bucket or Kong burst rate-limiting dynamics.

    Parameters
    ----------
    tokens_per_fill : int
        Number of tokens added each fill interval (> 0).
    fill_interval_sec : float
        Refill interval in seconds (> 0).
    max_tokens : int
        Maximum bucket capacity (burst allowance, >= tokens_per_fill).
    spike_rps : float
        Incoming spike request rate in requests per second (>= 0).
    spike_duration_sec : float
        Duration of the traffic spike in seconds (> 0).
    downstream_max_rps : float
        Sustained healthy capacity of the upstream service pool (> 0).
    retry_multiplier : float
        Effective amplification factor from client/gateway retries (>= 1.0).
    """
    if tokens_per_fill <= 0:
        raise ValueError("tokens_per_fill must be > 0")
    if fill_interval_sec <= 0:
        raise ValueError("fill_interval_sec must be > 0")
    if max_tokens <= 0:
        raise ValueError("max_tokens must be > 0")
    if spike_rps < 0:
        raise ValueError("spike_rps must be >= 0")
    if spike_duration_sec <= 0:
        raise ValueError("spike_duration_sec must be > 0")
    if downstream_max_rps <= 0:
        raise ValueError("downstream_max_rps must be > 0")
    if retry_multiplier < 1.0:
        raise ValueError("retry_multiplier must be >= 1.0")

    sustained_rps = tokens_per_fill / fill_interval_sec
    burst_multiplier = max_tokens / sustained_rps

    total_incoming = int(round(spike_rps * spike_duration_sec))
    # Available tokens across the spike window: full initial bucket + periodic refills
    refill_cycles = math.floor(spike_duration_sec / fill_interval_sec)
    total_available_tokens = max_tokens + (refill_cycles * tokens_per_fill)

    accepted = min(total_incoming, total_available_tokens)
    rejected = max(0, total_incoming - accepted)
    rejection_rate_pct = (rejected / total_incoming * 100.0) if total_incoming > 0 else 0.0

    # Peak 1-second forwarded RPS: up to initial bucket + 1s refill, bounded by spike_rps
    first_second_tokens = max_tokens + (tokens_per_fill / fill_interval_sec)
    effective_first_sec = min(spike_rps, first_second_tokens) * retry_multiplier
    downstream_util_pct = (effective_first_sec / downstream_max_rps) * 100.0
    downstream_overload = effective_first_sec > downstream_max_rps

    excess_first_sec = max(0.0, effective_first_sec - downstream_max_rps)
    queue_drain_seconds = (
        round(excess_first_sec / downstream_max_rps, 3) if excess_first_sec > 0 else 0.0
    )

    if downstream_overload and (burst_multiplier > 5.0 or downstream_util_pct >= 150.0):
        risk_tier = "CRITICAL"
    elif downstream_overload or burst_multiplier > 5.0:
        risk_tier = "HIGH"
    elif downstream_util_pct >= 80.0 or burst_multiplier > 3.0:
        risk_tier = "MEDIUM"
    else:
        risk_tier = "LOW"

    return TokenBucketBurstReport(
        sustained_rps=round(sustained_rps, 3),
        burst_tokens=max_tokens,
        fill_interval_sec=round(fill_interval_sec, 4),
        tokens_per_fill=tokens_per_fill,
        spike_rps=round(spike_rps, 3),
        spike_duration_sec=round(spike_duration_sec, 3),
        downstream_max_rps=round(downstream_max_rps, 3),
        burst_multiplier=round(burst_multiplier, 3),
        total_incoming_requests=total_incoming,
        accepted_requests=accepted,
        rejected_requests=rejected,
        rejection_rate_pct=round(rejection_rate_pct, 2),
        peak_forwarded_rps=round(effective_first_sec, 3),
        downstream_utilization_pct=round(downstream_util_pct, 2),
        downstream_overload=downstream_overload,
        queue_drain_seconds=queue_drain_seconds,
        risk_tier=risk_tier,
    )


def _parse_duration_seconds(raw: Any) -> Optional[float]:
    """Parse Envoy/Kong durations like '15s', '500ms', '2m', or numeric seconds."""
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower()
    if not text:
        return None
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h)?", text)
    if not match:
        return None
    val = float(match.group(1))
    unit = match.group(2) or "s"
    if unit == "ms":
        return val / 1000.0
    if unit == "s":
        return val
    if unit == "m":
        return val * 60.0
    if unit == "h":
        return val * 3600.0
    return None


def _make_finding(
    rule_id: str,
    resource: str,
    message: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> GatewayFinding:
    meta = RULE_CATALOG[rule_id]
    return GatewayFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        resource=resource,
        message=message,
        remediation=meta["remediation"],
        cwe=meta["cwe"],
        owasp_api=meta["owasp_api"],
        ls141_ref=meta["ls141_ref"],
        evidence=evidence or {},
    )


def _audit_listeners_and_tls(cfg: Dict[str, Any], findings: List[GatewayFinding]) -> None:
    listeners = cfg.get("listeners", [])
    if not listeners and cfg.get("kong_routes"):
        # Kong-only document: check kong_routes for HTTP without redirect
        for idx, route in enumerate(cfg.get("kong_routes", [])):
            rname = str(route.get("name", f"kong_route[{idx}]"))
            protocols = [str(p).lower() for p in route.get("protocols", [])]
            redirect_code = route.get("https_redirect_status_code")
            if "http" in protocols and redirect_code not in (301, 302, 307, 308):
                findings.append(
                    _make_finding(
                        "EKG-001",
                        f"kong.route.{rname}",
                        f"Kong route '{rname}' accepts plaintext HTTP without HTTPS redirect.",
                        {"protocols": protocols, "https_redirect_status_code": redirect_code},
                    )
                )

    for idx, listener in enumerate(listeners):
        lname = str(listener.get("name", f"listener[{idx}]"))
        port = listener.get("port", 0)
        tls = listener.get("tls") or {}
        tls_enabled = bool(tls.get("enabled", False))
        https_redirect = bool(listener.get("https_redirect", False))
        protocol = str(listener.get("protocol", "http")).lower()

        # EKG-001: Plaintext listener without redirect
        if (protocol == "http" or not tls_enabled) and not https_redirect:
            findings.append(
                _make_finding(
                    "EKG-001",
                    f"listener.{lname}",
                    f"Listener '{lname}' on port {port} serves plaintext HTTP without TLS or HTTPS redirect.",
                    {"port": port, "protocol": protocol, "tls_enabled": tls_enabled},
                )
            )

        # EKG-002: Weak TLS version or cipher suites
        if tls_enabled:
            min_ver = str(tls.get("min_version", "TLSv1_0"))
            ciphers = [str(c) for c in tls.get("cipher_suites", [])]
            weak_ciphers = [
                c for c in ciphers if any(tok in c.upper() for tok in WEAK_CIPHER_TOKENS)
            ]
            if min_ver in WEAK_TLS_VERSIONS or weak_ciphers:
                findings.append(
                    _make_finding(
                        "EKG-002",
                        f"listener.{lname}.tls",
                        f"Listener '{lname}' allows weak TLS min_version='{min_ver}' or weak ciphers {weak_ciphers}.",
                        {"min_version": min_ver, "weak_ciphers": weak_ciphers},
                    )
                )


def _audit_upstreams(cfg: Dict[str, Any], findings: List[GatewayFinding]) -> None:
    clusters = cfg.get("clusters", []) or cfg.get("upstreams", [])
    for idx, cluster in enumerate(clusters):
        cname = str(cluster.get("name", f"cluster[{idx}]"))
        sensitive = bool(cluster.get("sensitive", True))
        mtls = cluster.get("mtls") or cluster.get("upstream_tls") or {}
        mtls_enabled = bool(mtls.get("enabled", False))
        has_client_cert = bool(mtls.get("client_cert") or mtls.get("tls_certificates"))

        # EKG-003: Upstream mTLS missing/disabled
        if sensitive and (not mtls_enabled or not has_client_cert):
            findings.append(
                _make_finding(
                    "EKG-003",
                    f"cluster.{cname}",
                    f"Upstream cluster '{cname}' lacks full mTLS client certificate authentication.",
                    {"mtls_enabled": mtls_enabled, "has_client_cert": has_client_cert},
                )
            )

        # EKG-004: Missing SAN pinning on upstream TLS
        san_pins = mtls.get("verify_subject_alt_names") or mtls.get("match_typed_subject_alt_names") or []
        if mtls_enabled and not san_pins:
            findings.append(
                _make_finding(
                    "EKG-004",
                    f"cluster.{cname}.tls",
                    f"Upstream cluster '{cname}' enables TLS/mTLS without SAN pinning (verify_subject_alt_names).",
                    {"san_pins": san_pins},
                )
            )

        # EKG-010: Missing circuit breakers or excessive retries
        cb = cluster.get("circuit_breakers")
        retries = cluster.get("max_retries")
        if cb is None:
            findings.append(
                _make_finding(
                    "EKG-010",
                    f"cluster.{cname}.circuit_breakers",
                    f"Upstream cluster '{cname}' defines no circuit_breakers thresholds.",
                    {"circuit_breakers": None},
                )
            )
        else:
            max_conn = cb.get("max_connections")
            max_pending = cb.get("max_pending_requests")
            max_req = cb.get("max_requests")
            cb_retries = cb.get("max_retries", retries if retries is not None else 0)
            if (
                not max_conn
                or not max_pending
                or not max_req
                or (isinstance(cb_retries, (int, float)) and cb_retries > 5)
            ):
                findings.append(
                    _make_finding(
                        "EKG-010",
                        f"cluster.{cname}.circuit_breakers",
                        f"Upstream cluster '{cname}' has incomplete circuit_breakers or excessive max_retries ({cb_retries}).",
                        {
                            "max_connections": max_conn,
                            "max_pending_requests": max_pending,
                            "max_requests": max_req,
                            "max_retries": cb_retries,
                        },
                    )
                )

        # EKG-012: Missing outlier detection / passive health checks
        outlier = cluster.get("outlier_detection") or cluster.get("passive_healthcheck")
        if not outlier or not outlier.get("enabled", True):
            findings.append(
                _make_finding(
                    "EKG-012",
                    f"cluster.{cname}.outlier_detection",
                    f"Upstream cluster '{cname}' lacks outlier_detection / passive healthcheck ejection.",
                    {"outlier_detection": outlier},
                )
            )


def _audit_http_manager_and_security(cfg: Dict[str, Any], findings: List[GatewayFinding]) -> None:
    hcm = cfg.get("http_connection_manager", {})
    # EKG-005: Path normalization
    norm_path = hcm.get("normalize_path", False)
    merge_slashes = hcm.get("merge_slashes", False)
    escaped_action = str(hcm.get("path_with_escaped_slashes_action", "KEEP_UNCHANGED")).upper()
    if (not norm_path) or (not merge_slashes) or escaped_action == "KEEP_UNCHANGED":
        findings.append(
            _make_finding(
                "EKG-005",
                "http_connection_manager.path_normalization",
                (
                    f"Path normalization misconfigured: normalize_path={norm_path}, "
                    f"merge_slashes={merge_slashes}, escaped_slashes={escaped_action}."
                ),
                {
                    "normalize_path": norm_path,
                    "merge_slashes": merge_slashes,
                    "path_with_escaped_slashes_action": escaped_action,
                },
            )
        )

    # EKG-006: XFF trust boundary
    use_remote = hcm.get("use_remote_address", False)
    xff_hops = hcm.get("xff_num_trusted_hops", 0)
    skip_xff = hcm.get("skip_xff_append", False)
    trusted_ips = [str(ip) for ip in hcm.get("trusted_ips", [])]
    wildcard_trusted = any(ip in ("0.0.0.0/0", "::/0", "*") for ip in trusted_ips)
    if (not use_remote) or skip_xff or wildcard_trusted or (
        isinstance(xff_hops, int) and xff_hops < 0
    ):
        findings.append(
            _make_finding(
                "EKG-006",
                "http_connection_manager.xff",
                (
                    f"Untrusted XFF boundary: use_remote_address={use_remote}, "
                    f"skip_xff_append={skip_xff}, trusted_ips={trusted_ips}."
                ),
                {
                    "use_remote_address": use_remote,
                    "xff_num_trusted_hops": xff_hops,
                    "skip_xff_append": skip_xff,
                    "trusted_ips": trusted_ips,
                },
            )
        )

    # EKG-007: Exposed Envoy Admin or Kong Admin API
    admin = cfg.get("admin", {})
    if admin:
        admin_addr = str(admin.get("address", "0.0.0.0")).strip()
        admin_auth = bool(admin.get("mtls_required", False) or admin.get("rbac_enabled", False))
        is_loopback = admin_addr in ("127.0.0.1", "::1", "localhost")
        if (not is_loopback and not admin_auth) or admin_addr in NON_LOOPBACK_BIND_HOSTS:
            findings.append(
                _make_finding(
                    "EKG-007",
                    "admin.interface",
                    f"Gateway Admin interface bound to '{admin_addr}' (rbac/mtls={admin_auth}) exposes control plane.",
                    {"address": admin_addr, "auth_protected": admin_auth},
                )
            )

    # EKG-008 & EKG-009: Rate limiting and token-bucket burst multiplier
    rl = cfg.get("rate_limit", {})
    rl_enabled = bool(rl.get("enabled", False))
    if not rl_enabled:
        findings.append(
            _make_finding(
                "EKG-008",
                "rate_limit",
                "Global/route rate limiting is missing or disabled on the API gateway.",
                {"enabled": rl_enabled},
            )
        )
    else:
        tokens_per_fill = int(rl.get("tokens_per_fill", 0))
        fill_sec = _parse_duration_seconds(rl.get("fill_interval", "1s")) or 1.0
        max_tokens = int(rl.get("max_tokens", 0))
        if tokens_per_fill > 0 and max_tokens > 0 and fill_sec > 0:
            sustained_rps = tokens_per_fill / fill_sec
            burst_ratio = max_tokens / sustained_rps
            if burst_ratio > 5.0:
                findings.append(
                    _make_finding(
                        "EKG-009",
                        "rate_limit.token_bucket",
                        (
                            f"Token-bucket burst multiplier {burst_ratio:.2f}x exceeds 5.0x threshold "
                            f"(max_tokens={max_tokens}, sustained_rps={sustained_rps:.2f})."
                        ),
                        {
                            "max_tokens": max_tokens,
                            "sustained_rps": round(sustained_rps, 3),
                            "burst_multiplier": round(burst_ratio, 3),
                        },
                    )
                )
        else:
            findings.append(
                _make_finding(
                    "EKG-009",
                    "rate_limit.token_bucket",
                    "Rate limiter enabled without valid positive max_tokens and tokens_per_fill bounds.",
                    {"tokens_per_fill": tokens_per_fill, "max_tokens": max_tokens},
                )
            )

    # EKG-011: Bounded timeouts
    req_timeout = _parse_duration_seconds(hcm.get("request_timeout"))
    stream_idle = _parse_duration_seconds(hcm.get("stream_idle_timeout"))
    headers_timeout = _parse_duration_seconds(hcm.get("request_headers_timeout"))
    if (
        req_timeout is None
        or req_timeout <= 0
        or req_timeout > 60.0
        or stream_idle is None
        or stream_idle <= 0
        or stream_idle > 60.0
        or (headers_timeout is not None and (headers_timeout <= 0 or headers_timeout > 30.0))
    ):
        findings.append(
            _make_finding(
                "EKG-011",
                "http_connection_manager.timeouts",
                (
                    f"Unbounded or missing gateway timeouts: request_timeout={req_timeout}s, "
                    f"stream_idle_timeout={stream_idle}s, request_headers_timeout={headers_timeout}s."
                ),
                {
                    "request_timeout_sec": req_timeout,
                    "stream_idle_timeout_sec": stream_idle,
                    "request_headers_timeout_sec": headers_timeout,
                },
            )
        )

    # EKG-013: Permissive CORS
    cors = cfg.get("cors", {})
    if cors:
        origins = [str(o) for o in cors.get("allow_origins", [])]
        allow_creds = bool(cors.get("allow_credentials", False))
        has_wildcard = any(o.strip() in ("*", ".*") for o in origins)
        if has_wildcard and (allow_creds or len(origins) == 1):
            findings.append(
                _make_finding(
                    "EKG-013",
                    "http_connection_manager.cors",
                    f"Permissive wildcard CORS policy detected (origins={origins}, allow_credentials={allow_creds}).",
                    {"allow_origins": origins, "allow_credentials": allow_creds},
                )
            )

    # EKG-014: Server banner & internal debug header leakage
    server_transform = str(hcm.get("server_header_transformation", "OVERWRITE")).upper()
    removed_headers = {str(h).lower() for h in hcm.get("response_headers_to_remove", [])}
    expose_debug = bool(hcm.get("expose_envoy_debug_headers", False))
    if (
        server_transform == "OVERWRITE" and "server" not in removed_headers
    ) or expose_debug:
        findings.append(
            _make_finding(
                "EKG-014",
                "http_connection_manager.headers",
                (
                    f"Gateway leaks server identity or diagnostic headers "
                    f"(server_header_transformation={server_transform}, expose_debug={expose_debug})."
                ),
                {
                    "server_header_transformation": server_transform,
                    "response_headers_to_remove": sorted(removed_headers),
                    "expose_envoy_debug_headers": expose_debug,
                },
            )
        )

    # EKG-015: Structured access logging & sensitive header redaction
    access_log = cfg.get("access_log", {})
    log_enabled = bool(access_log.get("enabled", False))
    log_format = str(access_log.get("format", "")).lower()
    logged_headers = {str(h).lower() for h in access_log.get("logged_headers", [])}
    redacted_headers = {str(h).lower() for h in access_log.get("redacted_headers", [])}
    unredacted_secrets = sorted((logged_headers & SENSITIVE_LOG_HEADERS) - redacted_headers)
    if (not log_enabled) or (log_format != "json") or bool(unredacted_secrets):
        findings.append(
            _make_finding(
                "EKG-015",
                "http_connection_manager.access_log",
                (
                    f"Access logging misconfigured: enabled={log_enabled}, format='{log_format}', "
                    f"unredacted_sensitive_headers={unredacted_secrets}."
                ),
                {
                    "enabled": log_enabled,
                    "format": log_format,
                    "unredacted_sensitive_headers": unredacted_secrets,
                },
            )
        )


def audit_envoy_kong_config(config: Dict[str, Any]) -> List[GatewayFinding]:
    """Run all 15 Envoy/Kong API Gateway hardening checks (EKG-001..EKG-015)."""
    findings: List[GatewayFinding] = []
    _audit_listeners_and_tls(config, findings)
    _audit_upstreams(config, findings)
    _audit_http_manager_and_security(config, findings)
    return findings


def should_fail(findings: Sequence[GatewayFinding], fail_on: str) -> bool:
    """Return True if any finding meets or exceeds the fail_on severity threshold."""
    threshold = SEVERITY_ORDER.get(fail_on.upper(), SEVERITY_ORDER["HIGH"])
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)


def build_hardened_reference_config() -> Dict[str, Any]:
    """Return a compliant zero-finding reference Envoy/Kong configuration."""
    return {
        "gateway_type": "envoy",
        "listeners": [
            {
                "name": "edge_https_443",
                "port": 443,
                "protocol": "https",
                "tls": {
                    "enabled": True,
                    "min_version": "TLSv1_3",
                    "cipher_suites": [
                        "TLS_AES_256_GCM_SHA384",
                        "TLS_CHACHA20_POLY1305_SHA256",
                    ],
                },
            },
            {
                "name": "edge_http_80_redirect",
                "port": 80,
                "protocol": "http",
                "https_redirect": True,
                "tls": {"enabled": False},
            },
        ],
        "clusters": [
            {
                "name": "payments_service",
                "sensitive": True,
                "mtls": {
                    "enabled": True,
                    "client_cert": "/etc/envoy/certs/gateway-client.pem",
                    "match_typed_subject_alt_names": [
                        "spiffe://prod.laabe.internal/ns/payments/sa/payments-api"
                    ],
                },
                "circuit_breakers": {
                    "max_connections": 512,
                    "max_pending_requests": 256,
                    "max_requests": 1024,
                    "max_retries": 2,
                },
                "outlier_detection": {
                    "enabled": True,
                    "consecutive_5xx": 5,
                    "base_ejection_time": "30s",
                    "max_ejection_percent": 30,
                },
            }
        ],
        "http_connection_manager": {
            "normalize_path": True,
            "merge_slashes": True,
            "path_with_escaped_slashes_action": "REJECT_REQUEST",
            "use_remote_address": True,
            "xff_num_trusted_hops": 1,
            "skip_xff_append": False,
            "trusted_ips": ["10.20.0.0/16"],
            "request_timeout": "15s",
            "stream_idle_timeout": "20s",
            "request_headers_timeout": "10s",
            "server_header_transformation": "PASS_THROUGH",
            "response_headers_to_remove": ["server", "x-envoy-upstream-service-time"],
            "expose_envoy_debug_headers": False,
        },
        "admin": {
            "address": "127.0.0.1",
            "port": 9901,
            "mtls_required": True,
            "rbac_enabled": True,
        },
        "rate_limit": {
            "enabled": True,
            "tokens_per_fill": 200,
            "fill_interval": "1s",
            "max_tokens": 600,
        },
        "cors": {
            "allow_origins": ["https://app.laabe.example"],
            "allow_credentials": True,
        },
        "access_log": {
            "enabled": True,
            "format": "json",
            "logged_headers": ["x-request-id", "user-agent"],
            "redacted_headers": ["authorization", "cookie", "x-api-key"],
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Envoy/Kong API Gateway Security Auditor (EKG-001..EKG-015)"
    )
    parser.add_argument("--config", type=Path, help="Path to gateway JSON configuration.")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Exit 2 when any finding >= severity (default: HIGH).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    parser.add_argument(
        "--burst-calc",
        action="store_true",
        help="Run token-bucket burst calculation using --tokens-per-fill/--max-tokens/--spike-rps.",
    )
    parser.add_argument("--tokens-per-fill", type=int, default=200)
    parser.add_argument("--fill-interval", type=float, default=1.0)
    parser.add_argument("--max-tokens", type=int, default=600)
    parser.add_argument("--spike-rps", type=float, default=1000.0)
    parser.add_argument("--spike-duration", type=float, default=10.0)
    parser.add_argument("--downstream-max-rps", type=float, default=900.0)
    args = parser.parse_args(argv)

    if args.burst_calc:
        report = compute_token_bucket_burst(
            tokens_per_fill=args.tokens_per_fill,
            fill_interval_sec=args.fill_interval,
            max_tokens=args.max_tokens,
            spike_rps=args.spike_rps,
            spike_duration_sec=args.spike_duration,
            downstream_max_rps=args.downstream_max_rps,
        )
        print(json.dumps(report.to_dict(), indent=2))
        return 2 if report.downstream_overload else 0

    if not args.config:
        parser.error("--config is required unless --burst-calc is set.")

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    findings = audit_envoy_kong_config(cfg)

    if args.json:
        payload = {
            "auditor": "envoy_kong_gateway_auditor",
            "rules_evaluated": len(RULE_CATALOG),
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"[EKG Auditor] Evaluated {len(RULE_CATALOG)} rules -> {len(findings)} finding(s).")
        for f in findings:
            print(f"  - [{f.severity}] {f.rule_id} ({f.resource}): {f.message}")

    return 2 if should_fail(findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
