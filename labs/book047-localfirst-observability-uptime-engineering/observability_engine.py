"""Zero-Dependency Local-First Observability & Uptime Engineering Engine.

Companion reference implementation for:
  Local-First Observability & Uptime Engineering:
  Zero-Dependency Python Monitoring, Log Anomaly Detection & 99.9% SLA
  (Laabe Studio / QuanTong Master Inc.)

Pure Python 3 standard library implementation covering:
  1. HeartbeatProber       - HTTP/TCP active probes, ns latency, hysteresis
  2. TLSCertAuditor        - X.509 expiry tiers, SAN & TLS protocol checks
  3. LogParser & Tailer    - Nginx combined & JSONL parsing with inode rotation
  4. AnomalyDetector       - Rolling Z-Score, EWMA drift, 5xx surge, p99 breach
  5. TimeSeriesStore       - SQLite WAL + STRICT tables, rollups, SLA math
  6. AlertDeduplicator     - Fingerprinting, cooldowns, silence, HMAC signing
  7. StaticWarRoomGenerator- Self-contained HTML5 dashboard with inline SVG
"""

from __future__ import annotations

import collections
import contextlib
import dataclasses
import datetime
import email.utils
import hashlib
import hmac
import html
import json
import math
import os
import pathlib
import re
import socket
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# 1. Deterministic Heartbeat Probing & Multi-Layer Health Checks
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ProbeConfig:
    """Configuration for a single monitored HTTP or TCP endpoint."""

    name: str
    url: str
    probe_type: str = "http"  # "http" or "tcp"
    timeout_s: float = 3.0
    retries: int = 1
    retry_backoff_s: float = 0.05
    expected_status_min: int = 200
    expected_status_max: int = 299
    degraded_latency_ms: float = 800.0
    fail_threshold: int = 2
    recover_threshold: int = 2


@dataclasses.dataclass(frozen=True)
class ProbeSample:
    """Single immutable probe observation."""

    target: str
    ts: float
    ok: bool
    status_code: int
    latency_ms: float
    state: str  # "UP", "DEGRADED", "DOWN"
    error_msg: str = ""
    attempts: int = 1


@dataclasses.dataclass
class TargetState:
    """Mutable hysteresis tracker for one monitored target."""

    state: str = "UP"
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    last_transition_ts: float = 0.0


class HeartbeatProber:
    """Zero-dependency HTTP/TCP prober with retry backoff and hysteresis."""

    def __init__(
        self,
        clock: Callable[[], float] = time.time,
        sleeper: Callable[[float], None] = time.sleep,
        user_agent: str = "LocalFirstObservabilityProber/1.0",
    ) -> None:
        self._clock = clock
        self._sleeper = sleeper
        self._user_agent = user_agent
        self._states: Dict[str, TargetState] = {}
        self._lock = threading.Lock()

    def get_state(self, target_name: str) -> TargetState:
        """Return a copy of the current state tracker for a target."""
        with self._lock:
            st = self._states.get(target_name)
            if st is None:
                return TargetState()
            return dataclasses.replace(st)

    def _probe_http_once(self, cfg: ProbeConfig) -> Tuple[bool, int, float, str]:
        start_ns = time.perf_counter_ns()
        req = urllib.request.Request(
            cfg.url,
            method="GET",
            headers={"User-Agent": self._user_agent, "Cache-Control": "no-cache"},
        )
        try:
            with urllib.request.urlopen(req, timeout=cfg.timeout_s) as resp:
                status = int(getattr(resp, "status", resp.getcode()))
                # Read a small bounded body to ensure full response receipt
                resp.read(4096)
                elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                ok = cfg.expected_status_min <= status <= cfg.expected_status_max
                err = "" if ok else f"Unexpected HTTP status {status}"
                return ok, status, round(elapsed_ms, 3), err
        except urllib.error.HTTPError as exc:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            status = int(exc.code)
            reason = exc.reason
            exc.close()
            ok = cfg.expected_status_min <= status <= cfg.expected_status_max
            err = "" if ok else f"HTTPError {status}: {reason}"
            return ok, status, round(elapsed_ms, 3), err
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return False, 0, round(elapsed_ms, 3), f"{type(exc).__name__}: {exc}"

    def _probe_tcp_once(self, cfg: ProbeConfig) -> Tuple[bool, int, float, str]:
        parsed = urllib.parse.urlparse(cfg.url if "://" in cfg.url else f"tcp://{cfg.url}")
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not host:
            return False, 0, 0.0, f"Invalid TCP target: {cfg.url}"
        start_ns = time.perf_counter_ns()
        try:
            with socket.create_connection((host, port), timeout=cfg.timeout_s):
                elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return True, 200, round(elapsed_ms, 3), ""
        except (TimeoutError, socket.timeout, OSError) as exc:
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return False, 0, round(elapsed_ms, 3), f"{type(exc).__name__}: {exc}"

    def _apply_hysteresis(
        self,
        cfg: ProbeConfig,
        ok: bool,
        latency_ms: float,
        now_ts: float,
    ) -> str:
        with self._lock:
            st = self._states.setdefault(cfg.name, TargetState(last_transition_ts=now_ts))
            prev = st.state
            if not ok:
                st.consecutive_failures += 1
                st.consecutive_successes = 0
                if st.consecutive_failures >= max(1, cfg.fail_threshold):
                    st.state = "DOWN"
                elif st.state == "UP":
                    st.state = "DEGRADED"
            else:
                st.consecutive_successes += 1
                st.consecutive_failures = 0
                if st.state == "DOWN":
                    if st.consecutive_successes >= max(1, cfg.recover_threshold):
                        st.state = (
                            "DEGRADED"
                            if latency_ms >= cfg.degraded_latency_ms
                            else "UP"
                        )
                else:
                    st.state = (
                        "DEGRADED"
                        if latency_ms >= cfg.degraded_latency_ms
                        else "UP"
                    )
            if st.state != prev:
                st.last_transition_ts = now_ts
            return st.state

    def probe(self, cfg: ProbeConfig) -> ProbeSample:
        """Execute a probe with bounded retries and update hysteresis state."""
        max_attempts = max(1, cfg.retries + 1)
        ok = False
        status_code = 0
        latency_ms = 0.0
        error_msg = ""
        attempts = 0

        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            if cfg.probe_type == "tcp":
                ok, status_code, latency_ms, error_msg = self._probe_tcp_once(cfg)
            else:
                ok, status_code, latency_ms, error_msg = self._probe_http_once(cfg)
            if ok:
                break
            if attempt < max_attempts and cfg.retry_backoff_s > 0:
                self._sleeper(cfg.retry_backoff_s * attempt)

        now_ts = self._clock()
        state = self._apply_hysteresis(cfg, ok, latency_ms, now_ts)
        return ProbeSample(
            target=cfg.name,
            ts=now_ts,
            ok=ok,
            status_code=status_code,
            latency_ms=latency_ms,
            state=state,
            error_msg=error_msg,
            attempts=attempts,
        )


# ---------------------------------------------------------------------------
# 2. Proactive TLS/SSL Certificate Expiry & Handshake Auditing
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class TLSCertMetadata:
    """Normalized X.509 certificate metadata for live or offline evaluation."""

    hostname: str
    port: int
    subject_cn: str
    issuer_cn: str
    not_after_utc: datetime.datetime
    san_dns_names: Tuple[str, ...]
    tls_version: str
    cipher_name: str = ""


@dataclasses.dataclass(frozen=True)
class TLSAuditReport:
    """Evaluated TLS certificate health report."""

    hostname: str
    port: int
    days_remaining: float
    severity: str  # "OK", "NOTICE", "WARNING", "CRITICAL"
    san_valid: bool
    protocol_safe: bool
    tls_version: str
    not_after_iso: str
    issues: Tuple[str, ...]


class TLSCertAuditor:
    """X.509 expiry countdown, SAN hostname verification, and TLS protocol guard."""

    SAFE_PROTOCOLS = frozenset({"TLSv1.2", "TLSv1.3"})

    def __init__(
        self,
        notice_days: int = 30,
        warning_days: int = 14,
        critical_days: int = 7,
    ) -> None:
        self.notice_days = notice_days
        self.warning_days = warning_days
        self.critical_days = critical_days

    @staticmethod
    def _extract_cn(dn_tuples: Sequence[Sequence[Tuple[str, str]]]) -> str:
        for rdn in dn_tuples:
            for key, val in rdn:
                if key == "commonName":
                    return val
        return ""

    @staticmethod
    def match_hostname_san(hostname: str, san_dns_names: Sequence[str]) -> bool:
        """Check RFC-style exact or single-label wildcard DNS SAN match."""
        target = hostname.strip().lower().rstrip(".")
        if not target:
            return False
        for raw_pattern in san_dns_names:
            pattern = raw_pattern.strip().lower().rstrip(".")
            if pattern == target:
                return True
            if pattern.startswith("*."):
                suffix = pattern[2:]
                if "." in target:
                    first_label, remainder = target.split(".", 1)
                    if first_label and remainder == suffix:
                        return True
        return False

    @staticmethod
    def parse_x509_not_after(not_after_str: str) -> datetime.datetime:
        """Parse OpenSSL/Python ssl `notAfter` timestamp into timezone-aware UTC."""
        # Standard ssl.getpeercert() format: 'May 12 23:59:59 2027 GMT'
        try:
            dt = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
            return dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            parsed = email.utils.parsedate_to_datetime(not_after_str)
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=datetime.timezone.utc)
            return parsed.astimezone(datetime.timezone.utc)

    def fetch_live_metadata(
        self,
        hostname: str,
        port: int = 443,
        timeout_s: float = 5.0,
    ) -> TLSCertMetadata:
        """Perform a live TLS handshake using Python stdlib ssl and parse peer cert."""
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout_s) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                if not cert:
                    raise ssl.SSLError("Empty peer certificate dictionary returned")
                not_after = self.parse_x509_not_after(str(cert["notAfter"]))
                sans = tuple(
                    val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"
                )
                cipher_tuple = tls_sock.cipher()
                cipher_name = cipher_tuple[0] if cipher_tuple else ""
                return TLSCertMetadata(
                    hostname=hostname,
                    port=port,
                    subject_cn=self._extract_cn(cert.get("subject", ())),
                    issuer_cn=self._extract_cn(cert.get("issuer", ())),
                    not_after_utc=not_after,
                    san_dns_names=sans,
                    tls_version=tls_sock.version() or "UNKNOWN",
                    cipher_name=cipher_name,
                )

    def evaluate_metadata(
        self,
        meta: TLSCertMetadata,
        now_utc: Optional[datetime.datetime] = None,
    ) -> TLSAuditReport:
        """Evaluate certificate metadata deterministically (works 100% offline)."""
        ref_now = now_utc or datetime.datetime.now(datetime.timezone.utc)
        if ref_now.tzinfo is None:
            ref_now = ref_now.replace(tzinfo=datetime.timezone.utc)
        not_after = meta.not_after_utc
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=datetime.timezone.utc)

        delta_s = (not_after - ref_now).total_seconds()
        days_remaining = round(delta_s / 86400.0, 2)

        issues: List[str] = []
        severity = "OK"

        if days_remaining <= 0:
            severity = "CRITICAL"
            issues.append(f"Certificate expired {abs(days_remaining):.2f} days ago")
        elif days_remaining <= self.critical_days:
            severity = "CRITICAL"
            issues.append(f"Certificate expires in {days_remaining:.2f} days (<= {self.critical_days}d)")
        elif days_remaining <= self.warning_days:
            severity = "WARNING"
            issues.append(f"Certificate expires in {days_remaining:.2f} days (<= {self.warning_days}d)")
        elif days_remaining <= self.notice_days:
            severity = "NOTICE"
            issues.append(f"Certificate expires in {days_remaining:.2f} days (<= {self.notice_days}d)")

        san_valid = self.match_hostname_san(meta.hostname, meta.san_dns_names)
        if not san_valid:
            issues.append(f"Hostname '{meta.hostname}' not covered by SAN list")
            severity = "CRITICAL"

        protocol_safe = meta.tls_version in self.SAFE_PROTOCOLS
        if not protocol_safe:
            issues.append(f"Deprecated or weak TLS protocol negotiated: {meta.tls_version}")
            if severity in ("OK", "NOTICE"):
                severity = "WARNING"

        return TLSAuditReport(
            hostname=meta.hostname,
            port=meta.port,
            days_remaining=days_remaining,
            severity=severity,
            san_valid=san_valid,
            protocol_safe=protocol_safe,
            tls_version=meta.tls_version,
            not_after_iso=not_after.isoformat(),
            issues=tuple(issues),
        )


# ---------------------------------------------------------------------------
# 3. High-Throughput Nginx & JSONL Log Ingestion Without External Brokers
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class LogEntry:
    """Unified structured representation for Nginx combined and JSONL records."""

    ts: float
    source_format: str  # "nginx" or "jsonl"
    client_ip: str
    method: str
    path: str
    status: int
    bytes_sent: int
    latency_ms: float
    level: str = "INFO"
    message: str = ""


@dataclasses.dataclass
class LogParseStats:
    """Counters for parsing quality and malformed line resilience."""

    total_lines: int = 0
    nginx_parsed: int = 0
    jsonl_parsed: int = 0
    malformed_lines: int = 0


class LogParser:
    """Zero-dependency unified parser for Nginx combined logs and structured JSONL."""

    # Supports standard Nginx combined format plus optional trailing rt=<sec>
    NGINX_COMBINED_RE = re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
        r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/\d\.\d)?"\s+'
        r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)\s+'
        r'"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
        r'(?:\s+rt=(?P<rt>[0-9.]+))?\s*$'
    )

    def __init__(self) -> None:
        self.stats = LogParseStats()

    @staticmethod
    def _parse_nginx_time(raw_time: str) -> float:
        # Example: 10/Dec/2026:14:22:05 +0000
        dt = datetime.datetime.strptime(raw_time, "%d/%b/%Y:%H:%M:%S %z")
        return dt.timestamp()

    @staticmethod
    def _parse_iso_or_epoch(value: Any) -> float:
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, str):
            txt = value.strip()
            if txt.endswith("Z"):
                txt = txt[:-1] + "+00:00"
            return datetime.datetime.fromisoformat(txt).timestamp()
        raise ValueError(f"Unsupported timestamp value: {value!r}")

    def parse_line(self, line: str) -> Optional[LogEntry]:
        """Parse a single log line (JSONL or Nginx combined); returns None if malformed."""
        stripped = line.strip()
        if not stripped:
            return None
        self.stats.total_lines += 1

        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
                if not isinstance(obj, dict):
                    raise ValueError("JSON root must be an object")
                ts_val = self._parse_iso_or_epoch(obj.get("ts", obj.get("timestamp", time.time())))
                status = int(obj.get("status", 200))
                latency_ms = float(obj.get("latency_ms", obj.get("duration_ms", 0.0)))
                bytes_sent = int(obj.get("bytes_sent", obj.get("bytes", 0)))
                level = str(obj.get("level", "ERROR" if status >= 500 else "INFO")).upper()
                self.stats.jsonl_parsed += 1
                return LogEntry(
                    ts=ts_val,
                    source_format="jsonl",
                    client_ip=str(obj.get("client_ip", obj.get("ip", "0.0.0.0"))),
                    method=str(obj.get("method", "GET")).upper(),
                    path=str(obj.get("path", "/")),
                    status=status,
                    bytes_sent=bytes_sent,
                    latency_ms=latency_ms,
                    level=level,
                    message=str(obj.get("message", "")),
                )
            except (json.JSONDecodeError, ValueError, TypeError):
                self.stats.malformed_lines += 1
                return None

        match = self.NGINX_COMBINED_RE.match(stripped)
        if not match:
            self.stats.malformed_lines += 1
            return None

        try:
            ts_val = self._parse_nginx_time(match.group("time"))
            status = int(match.group("status"))
            raw_bytes = match.group("bytes")
            bytes_sent = 0 if raw_bytes == "-" else int(raw_bytes)
            rt_str = match.group("rt")
            latency_ms = round(float(rt_str) * 1000.0, 3) if rt_str else 0.0
            level = "ERROR" if status >= 500 else ("WARN" if status >= 400 else "INFO")
            self.stats.nginx_parsed += 1
            return LogEntry(
                ts=ts_val,
                source_format="nginx",
                client_ip=match.group("ip"),
                method=match.group("method"),
                path=match.group("path"),
                status=status,
                bytes_sent=bytes_sent,
                latency_ms=latency_ms,
                level=level,
                message="",
            )
        except ValueError:
            self.stats.malformed_lines += 1
            return None


class RotatingLogTailer:
    """Inode-aware incremental file tailer surviving logrotate swaps & truncations."""

    def __init__(self, path: pathlib.Path) -> None:
        self.path = pathlib.Path(path)
        self._inode: Optional[int] = None
        self._offset: int = 0

    def read_new_lines(self) -> List[str]:
        """Read all newly appended complete lines since the last poll."""
        if not self.path.exists():
            return []
        st = os.stat(self.path)
        current_inode = st.st_ino
        current_size = st.st_size

        # Detect rotation (inode changed) or copytruncate (file shrunk)
        if self._inode is None or current_inode != self._inode or current_size < self._offset:
            self._inode = current_inode
            self._offset = 0

        lines: List[str] = []
        with self.path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(self._offset)
            while True:
                pos_before = fh.tell()
                line = fh.readline()
                if not line:
                    break
                # Only advance past complete newline-terminated lines
                if not line.endswith("\n"):
                    fh.seek(pos_before)
                    break
                lines.append(line)
            self._offset = fh.tell()
        return lines


# ---------------------------------------------------------------------------
# 4. Statistical Log Anomaly Detection (Rolling Z-Score, EWMA, 5xx, p99)
# ---------------------------------------------------------------------------


def compute_percentile(values: Sequence[float], pct: float) -> float:
    """Pure-Python linear-interpolation percentile (0.0 <= pct <= 100.0)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (max(0.0, min(100.0, pct)) / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return float(ordered[lo])
    frac = rank - lo
    return float(ordered[lo] + (ordered[hi] - ordered[lo]) * frac)


@dataclasses.dataclass(frozen=True)
class AnomalyAlert:
    """Anomaly signal raised by statistical monitoring gates."""

    metric: str
    detector: str  # "zscore", "ewma_drift", "http_5xx_surge", "p99_breach"
    severity: str  # "WARNING", "CRITICAL"
    value: float
    baseline: float
    score: float
    message: str


class AnomalyDetector:
    """Pure standard-library statistical anomaly engine for metrics and log streams."""

    def __init__(
        self,
        window_size: int = 30,
        min_samples: int = 8,
        zscore_threshold: float = 3.0,
        ewma_alpha: float = 0.25,
        ewma_drift_ratio: float = 1.6,
        error_window_size: int = 50,
        error_5xx_rate_threshold: float = 0.05,
        p99_latency_threshold_ms: float = 500.0,
    ) -> None:
        self.window_size = window_size
        self.min_samples = min_samples
        self.zscore_threshold = zscore_threshold
        self.ewma_alpha = ewma_alpha
        self.ewma_drift_ratio = ewma_drift_ratio
        self.error_window_size = error_window_size
        self.error_5xx_rate_threshold = error_5xx_rate_threshold
        self.p99_latency_threshold_ms = p99_latency_threshold_ms

        self._latency_window: Deque[float] = collections.deque(maxlen=window_size)
        self._status_window: Deque[int] = collections.deque(maxlen=error_window_size)
        self._ewma_fast: Optional[float] = None
        self._ewma_slow: Optional[float] = None

    def observe_metric(self, metric_name: str, value: float) -> List[AnomalyAlert]:
        """Evaluate a numeric sample against rolling Z-Score and dual-EWMA drift."""
        alerts: List[AnomalyAlert] = []

        if len(self._latency_window) >= self.min_samples:
            n = len(self._latency_window)
            mean = sum(self._latency_window) / n
            variance = sum((x - mean) ** 2 for x in self._latency_window) / max(1, n - 1)
            std = math.sqrt(variance)
            if std > 1e-9:
                z = (value - mean) / std
                if z >= self.zscore_threshold:
                    sev = "CRITICAL" if z >= (self.zscore_threshold * 1.5) else "WARNING"
                    alerts.append(
                        AnomalyAlert(
                            metric=metric_name,
                            detector="zscore",
                            severity=sev,
                            value=round(value, 3),
                            baseline=round(mean, 3),
                            score=round(z, 3),
                            message=f"{metric_name} Z-Score spike: {value:.2f} vs mean {mean:.2f} (z={z:.2f})",
                        )
                    )

        # Update dual EWMA (fast vs slow baseline) for gradual drift detection
        if self._ewma_fast is None or self._ewma_slow is None:
            self._ewma_fast = value
            self._ewma_slow = value
        else:
            self._ewma_fast = self.ewma_alpha * value + (1.0 - self.ewma_alpha) * self._ewma_fast
            slow_alpha = self.ewma_alpha / 4.0
            self._ewma_slow = slow_alpha * value + (1.0 - slow_alpha) * self._ewma_slow
            if (
                len(self._latency_window) >= self.min_samples
                and self._ewma_slow > 1e-6
                and (self._ewma_fast / self._ewma_slow) >= self.ewma_drift_ratio
            ):
                ratio = self._ewma_fast / self._ewma_slow
                alerts.append(
                    AnomalyAlert(
                        metric=metric_name,
                        detector="ewma_drift",
                        severity="WARNING",
                        value=round(self._ewma_fast, 3),
                        baseline=round(self._ewma_slow, 3),
                        score=round(ratio, 3),
                        message=(
                            f"{metric_name} EWMA drift: fast={self._ewma_fast:.2f} "
                            f"vs slow={self._ewma_slow:.2f} (ratio={ratio:.2f}x)"
                        ),
                    )
                )

        self._latency_window.append(value)

        if len(self._latency_window) >= self.min_samples:
            p99 = compute_percentile(tuple(self._latency_window), 99.0)
            if p99 >= self.p99_latency_threshold_ms and value >= self.p99_latency_threshold_ms:
                alerts.append(
                    AnomalyAlert(
                        metric=metric_name,
                        detector="p99_breach",
                        severity="WARNING",
                        value=round(p99, 3),
                        baseline=self.p99_latency_threshold_ms,
                        score=round(p99 / max(1e-6, self.p99_latency_threshold_ms), 3),
                        message=f"{metric_name} rolling p99={p99:.2f}ms exceeded {self.p99_latency_threshold_ms:.1f}ms",
                    )
                )

        return alerts

    def observe_log(self, entry: LogEntry) -> List[AnomalyAlert]:
        """Evaluate a parsed LogEntry for latency spikes and HTTP 5xx surges."""
        alerts: List[AnomalyAlert] = []
        if entry.latency_ms > 0.0:
            alerts.extend(self.observe_metric("http_latency_ms", entry.latency_ms))

        self._status_window.append(entry.status)
        if len(self._status_window) >= self.min_samples:
            err_5xx = sum(1 for code in self._status_window if 500 <= code <= 599)
            rate = err_5xx / len(self._status_window)
            if rate >= self.error_5xx_rate_threshold:
                sev = "CRITICAL" if rate >= (self.error_5xx_rate_threshold * 2.0) else "WARNING"
                alerts.append(
                    AnomalyAlert(
                        metric="http_5xx_rate",
                        detector="http_5xx_surge",
                        severity=sev,
                        value=round(rate, 4),
                        baseline=self.error_5xx_rate_threshold,
                        score=round(rate / max(1e-9, self.error_5xx_rate_threshold), 3),
                        message=(
                            f"HTTP 5xx surge: {err_5xx}/{len(self._status_window)} "
                            f"({rate * 100:.2f}% >= {self.error_5xx_rate_threshold * 100:.2f}%)"
                        ),
                    )
                )
        return alerts


# ---------------------------------------------------------------------------
# 5. SQLite WAL Time-Series Storage, Downsampling & Retention Rollups
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class SLASummary:
    """Computed availability, latency percentiles, and SLA error-budget burn."""

    target: str
    total_probes: int
    ok_probes: int
    availability_pct: float
    target_sla_pct: float
    monthly_budget_minutes: float
    estimated_downtime_minutes: float
    budget_remaining_pct: float
    p50_ms: float
    p95_ms: float
    p99_ms: float


class TimeSeriesStore:
    """SQLite WAL + STRICT time-series engine with minute/hour rollups & pruning."""

    SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS raw_probes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT NOT NULL,
        ts REAL NOT NULL,
        ok INTEGER NOT NULL,
        status_code INTEGER NOT NULL,
        latency_ms REAL NOT NULL,
        state TEXT NOT NULL,
        error_msg TEXT NOT NULL
    ) STRICT;

    CREATE INDEX IF NOT EXISTS idx_raw_probes_target_ts
        ON raw_probes(target, ts);

    CREATE TABLE IF NOT EXISTS rollup_minute (
        target TEXT NOT NULL,
        bucket_ts INTEGER NOT NULL,
        sample_count INTEGER NOT NULL,
        ok_count INTEGER NOT NULL,
        avg_latency_ms REAL NOT NULL,
        p95_latency_ms REAL NOT NULL,
        max_latency_ms REAL NOT NULL,
        PRIMARY KEY (target, bucket_ts)
    ) STRICT;

    CREATE TABLE IF NOT EXISTS rollup_hour (
        target TEXT NOT NULL,
        bucket_ts INTEGER NOT NULL,
        sample_count INTEGER NOT NULL,
        ok_count INTEGER NOT NULL,
        avg_latency_ms REAL NOT NULL,
        p95_latency_ms REAL NOT NULL,
        max_latency_ms REAL NOT NULL,
        PRIMARY KEY (target, bucket_ts)
    ) STRICT;
    """

    def __init__(self, db_path: pathlib.Path | str) -> None:
        self.db_path = pathlib.Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0)
            try:
                conn.execute("PRAGMA auto_vacuum=INCREMENTAL;")
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.executescript(self.SCHEMA_SQL)
                conn.commit()
            finally:
                conn.close()

    def journal_mode(self) -> str:
        """Inspect active SQLite journal mode (expected: 'wal')."""
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    def record_probe(self, sample: ProbeSample) -> None:
        """Persist a single ProbeSample transactionally."""
        self.record_probes_batch([sample])

    def record_probes_batch(self, samples: Sequence[ProbeSample]) -> int:
        """Persist a batch of ProbeSample records inside one WAL transaction."""
        if not samples:
            return 0
        rows = [
            (
                s.target,
                float(s.ts),
                1 if s.ok else 0,
                int(s.status_code),
                float(s.latency_ms),
                s.state,
                s.error_msg,
            )
            for s in samples
        ]
        with self._lock:
            with contextlib.closing(self._connect()) as conn:
                conn.executemany(
                    """
                    INSERT INTO raw_probes
                        (target, ts, ok, status_code, latency_ms, state, error_msg)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                conn.commit()
        return len(rows)

    def rollup_to_minutes(self, since_ts: float = 0.0) -> int:
        """Aggregate raw probes into 60-second downsampled buckets."""
        return self._rollup_from_raw("rollup_minute", 60, since_ts)

    def rollup_to_hours(self, since_ts: float = 0.0) -> int:
        """Aggregate raw probes into 3600-second downsampled buckets."""
        return self._rollup_from_raw("rollup_hour", 3600, since_ts)

    def _rollup_from_raw(self, table_name: str, bucket_seconds: int, since_ts: float) -> int:
        assert table_name in ("rollup_minute", "rollup_hour")
        with self._lock:
            with contextlib.closing(self._connect()) as conn:
                rows = conn.execute(
                    """
                    SELECT target, ts, ok, latency_ms
                    FROM raw_probes
                    WHERE ts >= ?
                    ORDER BY target, ts
                    """,
                    (since_ts,),
                ).fetchall()

                grouped: Dict[Tuple[str, int], List[Tuple[int, float]]] = {}
                for target, ts_val, ok_int, lat_ms in rows:
                    bucket = int(ts_val // bucket_seconds) * bucket_seconds
                    grouped.setdefault((target, bucket), []).append((int(ok_int), float(lat_ms)))

                upsert_rows = []
                for (target, bucket), items in grouped.items():
                    sample_count = len(items)
                    ok_count = sum(ok_i for ok_i, _ in items)
                    lats = [lat for _, lat in items]
                    avg_lat = round(sum(lats) / sample_count, 3)
                    p95_lat = round(compute_percentile(lats, 95.0), 3)
                    max_lat = round(max(lats), 3)
                    upsert_rows.append(
                        (target, bucket, sample_count, ok_count, avg_lat, p95_lat, max_lat)
                    )

                conn.executemany(
                    f"""
                    INSERT INTO {table_name}
                        (target, bucket_ts, sample_count, ok_count,
                         avg_latency_ms, p95_latency_ms, max_latency_ms)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(target, bucket_ts) DO UPDATE SET
                        sample_count=excluded.sample_count,
                        ok_count=excluded.ok_count,
                        avg_latency_ms=excluded.avg_latency_ms,
                        p95_latency_ms=excluded.p95_latency_ms,
                        max_latency_ms=excluded.max_latency_ms
                    """,
                    upsert_rows,
                )
                conn.commit()
                return len(upsert_rows)

    def fetch_rollups(self, table_name: str, target: str) -> List[Dict[str, Any]]:
        """Read minute or hour rollups for a target ordered chronologically."""
        if table_name not in ("rollup_minute", "rollup_hour"):
            raise ValueError(f"Unsupported rollup table: {table_name}")
        with contextlib.closing(self._connect()) as conn:
            cur = conn.execute(
                f"""
                SELECT bucket_ts, sample_count, ok_count, avg_latency_ms,
                       p95_latency_ms, max_latency_ms
                FROM {table_name}
                WHERE target = ?
                ORDER BY bucket_ts ASC
                """,
                (target,),
            )
            return [
                {
                    "bucket_ts": r[0],
                    "sample_count": r[1],
                    "ok_count": r[2],
                    "avg_latency_ms": r[3],
                    "p95_latency_ms": r[4],
                    "max_latency_ms": r[5],
                }
                for r in cur.fetchall()
            ]

    def compute_sla_summary(
        self,
        target: str,
        since_ts: float = 0.0,
        target_sla_pct: float = 99.9,
        month_days: float = 30.4375,
    ) -> SLASummary:
        """Compute availability %, p50/p95/p99 latency, and monthly error budget burn."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT ok, latency_ms
                FROM raw_probes
                WHERE target = ? AND ts >= ?
                """,
                (target, since_ts),
            ).fetchall()

        total = len(rows)
        ok_count = sum(int(r[0]) for r in rows)
        lats = [float(r[1]) for r in rows]

        monthly_minutes = month_days * 24.0 * 60.0
        allowed_downtime = monthly_minutes * (1.0 - (target_sla_pct / 100.0))

        if total == 0:
            avail_pct = 100.0
            est_down_min = 0.0
            budget_rem_pct = 100.0
        else:
            avail_pct = (ok_count / total) * 100.0
            est_down_min = monthly_minutes * (1.0 - (ok_count / total))
            if allowed_downtime <= 1e-9:
                budget_rem_pct = 0.0 if est_down_min > 0 else 100.0
            else:
                budget_rem_pct = max(
                    0.0, (1.0 - (est_down_min / allowed_downtime)) * 100.0
                )

        return SLASummary(
            target=target,
            total_probes=total,
            ok_probes=ok_count,
            availability_pct=round(avail_pct, 4),
            target_sla_pct=target_sla_pct,
            monthly_budget_minutes=round(allowed_downtime, 2),
            estimated_downtime_minutes=round(est_down_min, 2),
            budget_remaining_pct=round(budget_rem_pct, 2),
            p50_ms=round(compute_percentile(lats, 50.0), 3),
            p95_ms=round(compute_percentile(lats, 95.0), 3),
            p99_ms=round(compute_percentile(lats, 99.0), 3),
        )

    def prune_retention(self, raw_cutoff_ts: float) -> int:
        """Delete aged raw probe rows and reclaim pages via incremental_vacuum."""
        with self._lock:
            with contextlib.closing(self._connect()) as conn:
                cur = conn.execute("DELETE FROM raw_probes WHERE ts < ?", (raw_cutoff_ts,))
                deleted = int(cur.rowcount)
                conn.commit()
                conn.execute("PRAGMA incremental_vacuum(64);")
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                return deleted


# ---------------------------------------------------------------------------
# 6. Alert Routing, Deduplication, Cooldowns & Offline Audit Fallback
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class AlertEvent:
    """Normalized alert signal entering the deduplication and routing gate."""

    target: str
    category: str  # e.g. "heartbeat", "tls_expiry", "log_anomaly"
    severity: str  # "INFO", "NOTICE", "WARNING", "CRITICAL"
    summary: str
    ts: float
    resolved: bool = False


@dataclasses.dataclass(frozen=True)
class MaintenanceWindow:
    """Scheduled silence period preventing alert fatigue during planned work."""

    target_pattern: str  # exact target name or "*"
    start_ts: float
    end_ts: float
    reason: str = "Scheduled maintenance"


@dataclasses.dataclass(frozen=True)
class AlertDecision:
    """Result of evaluating an AlertEvent through deduplication & cooldown gates."""

    should_dispatch: bool
    fingerprint: str
    reason: str
    event: AlertEvent


class AlertDeduplicator:
    """Fingerprint deduplication, cooldown suppression, silence windows, and HMAC signing."""

    SEVERITY_RANK = {"INFO": 0, "NOTICE": 1, "WARNING": 2, "CRITICAL": 3}

    def __init__(self, cooldown_s: float = 300.0) -> None:
        self.cooldown_s = cooldown_s
        self._active: Dict[str, Tuple[float, str]] = {}
        self._maintenance: List[MaintenanceWindow] = []

    def add_maintenance_window(self, window: MaintenanceWindow) -> None:
        self._maintenance.append(window)

    @staticmethod
    def fingerprint(target: str, category: str) -> str:
        raw = f"{target.strip().lower()}::{category.strip().lower()}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:16]

    def _in_maintenance(self, target: str, ts: float) -> Optional[MaintenanceWindow]:
        for win in self._maintenance:
            if win.start_ts <= ts <= win.end_ts:
                if win.target_pattern == "*" or win.target_pattern == target:
                    return win
        return None

    def evaluate(self, event: AlertEvent) -> AlertDecision:
        """Decide whether an alert should dispatch, suppress, or emit a recovery."""
        fp = self.fingerprint(event.target, event.category)

        if event.resolved:
            if fp in self._active:
                del self._active[fp]
                return AlertDecision(True, fp, "recovery_emitted", event)
            return AlertDecision(False, fp, "no_active_incident", event)

        maint = self._in_maintenance(event.target, event.ts)
        if maint is not None:
            return AlertDecision(False, fp, f"silenced_maintenance:{maint.reason}", event)

        existing = self._active.get(fp)
        if existing is not None:
            last_sent_ts, prev_sev = existing
            escalated = self.SEVERITY_RANK.get(event.severity, 0) > self.SEVERITY_RANK.get(
                prev_sev, 0
            )
            if not escalated and (event.ts - last_sent_ts) < self.cooldown_s:
                return AlertDecision(False, fp, "suppressed_cooldown", event)
            self._active[fp] = (event.ts, event.severity)
            reason = "severity_escalated" if escalated else "cooldown_expired_renotify"
            return AlertDecision(True, fp, reason, event)

        self._active[fp] = (event.ts, event.severity)
        return AlertDecision(True, fp, "new_incident", event)

    @staticmethod
    def build_signed_webhook_payload(
        decision: AlertDecision,
        hmac_signing_salt: str,
    ) -> Tuple[bytes, Dict[str, str]]:
        """Serialize alert payload and sign via HMAC-SHA256 for webhook receivers."""
        body_dict = {
            "fingerprint": decision.fingerprint,
            "reason": decision.reason,
            "target": decision.event.target,
            "category": decision.event.category,
            "severity": decision.event.severity,
            "summary": decision.event.summary,
            "ts": decision.event.ts,
            "resolved": decision.event.resolved,
        }
        payload_bytes = json.dumps(body_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hmac.new(
            hmac_signing_salt.encode("utf-8"), payload_bytes, hashlib.sha256
        ).hexdigest()
        headers = {
            "Content-Type": "application/json",
            "X-Observability-Signature": f"sha256={digest}",
            "X-Observability-Fingerprint": decision.fingerprint,
        }
        return payload_bytes, headers

    @staticmethod
    def verify_webhook_signature(
        payload_bytes: bytes,
        signature_header: str,
        hmac_signing_salt: str,
    ) -> bool:
        """Constant-time webhook HMAC-SHA256 verification."""
        if not signature_header.startswith("sha256="):
            return False
        provided = signature_header.split("=", 1)[1]
        expected = hmac.new(
            hmac_signing_salt.encode("utf-8"), payload_bytes, hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(provided, expected)

    @staticmethod
    def write_offline_audit(
        audit_path: pathlib.Path,
        decision: AlertDecision,
    ) -> None:
        """Append dispatched alert to local JSONL audit log with POSIX 0600 hardening."""
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "fingerprint": decision.fingerprint,
            "reason": decision.reason,
            "target": decision.event.target,
            "category": decision.event.category,
            "severity": decision.event.severity,
            "summary": decision.event.summary,
            "ts": decision.event.ts,
            "resolved": decision.event.resolved,
        }
        line = json.dumps(record, sort_keys=True) + "\n"
        fd = os.open(str(audit_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
        try:
            os.chmod(audit_path, 0o600)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# 7. Generating Self-Contained Static HTML Uptime War-Rooms
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class DailyUptimeCell:
    """Single day entry in the 90-day uptime heatmap bar."""

    date_iso: str
    uptime_pct: Optional[float]  # None indicates no telemetry recorded


@dataclasses.dataclass(frozen=True)
class WarRoomData:
    """Complete dataset required to render a static single-file HTML war-room."""

    title: str
    generated_at_iso: str
    sla_summaries: Tuple[SLASummary, ...]
    latency_points_ms: Tuple[Tuple[str, float], ...]  # (label, latency_ms)
    daily_uptime: Tuple[DailyUptimeCell, ...]
    incidents: Tuple[Dict[str, Any], ...]


class StaticWarRoomGenerator:
    """Zero-frontend-toolchain single-file HTML5 + inline SVG status war-room."""

    @staticmethod
    def _render_latency_svg(
        points: Sequence[Tuple[str, float]],
        p95_line_ms: float = 250.0,
        width: int = 760,
        height: int = 210,
    ) -> str:
        pad_l, pad_r, pad_t, pad_b = 56, 20, 20, 34
        plot_w = width - pad_l - pad_r
        plot_h = height - pad_t - pad_b

        if not points:
            return (
                f'<svg viewBox="0 0 {width} {height}" role="img" '
                f'aria-label="Latency sparkline">'
                f'<rect width="{width}" height="{height}" rx="8" fill="#0f172a"/>'
                f'<text x="{width // 2}" y="{height // 2}" fill="#94a3b8" '
                f'text-anchor="middle" font-size="14">No latency telemetry available</text>'
                f"</svg>"
            )

        vals = [v for _, v in points]
        y_max = max(max(vals), p95_line_ms, 10.0) * 1.15
        n = len(points)
        coords: List[Tuple[float, float]] = []
        for idx, (_, val) in enumerate(points):
            x = pad_l + (plot_w * idx / max(1, n - 1)) if n > 1 else pad_l + plot_w / 2.0
            y = pad_t + plot_h - (val / y_max) * plot_h
            coords.append((round(x, 2), round(y, 2)))

        poly_pts = " ".join(f"{x},{y}" for x, y in coords)
        area_pts = f"{coords[0][0]},{pad_t + plot_h} {poly_pts} {coords[-1][0]},{pad_t + plot_h}"
        p95_y = round(pad_t + plot_h - (p95_line_ms / y_max) * plot_h, 2)

        grid_lines = []
        for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
            gy = round(pad_t + plot_h * (1.0 - frac), 2)
            label_ms = int(round(y_max * frac))
            grid_lines.append(
                f'<line x1="{pad_l}" y1="{gy}" x2="{width - pad_r}" y2="{gy}" '
                f'stroke="#1e293b" stroke-width="1"/>'
                f'<text x="{pad_l - 8}" y="{gy + 4}" fill="#94a3b8" '
                f'text-anchor="end" font-size="11">{label_ms}ms</text>'
            )

        first_lbl = html.escape(points[0][0])
        last_lbl = html.escape(points[-1][0])

        return (
            f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
            f'aria-label="Response latency trend chart">\n'
            f'  <defs><linearGradient id="latFill" x1="0" y1="0" x2="0" y2="1">'
            f'<stop offset="0%" stop-color="#10b981" stop-opacity="0.35"/>'
            f'<stop offset="100%" stop-color="#10b981" stop-opacity="0.02"/>'
            f"</linearGradient></defs>\n"
            f'  <rect width="{width}" height="{height}" rx="8" fill="#0f172a"/>\n'
            f'  {"".join(grid_lines)}\n'
            f'  <line x1="{pad_l}" y1="{p95_y}" x2="{width - pad_r}" y2="{p95_y}" '
            f'stroke="#f59e0b" stroke-width="1.5" stroke-dasharray="5,4"/>\n'
            f'  <text x="{width - pad_r - 4}" y="{p95_y - 5}" fill="#f59e0b" '
            f'text-anchor="end" font-size="11">p95 SLA ({p95_line_ms:.0f}ms)</text>\n'
            f'  <polygon points="{area_pts}" fill="url(#latFill)"/>\n'
            f'  <polyline points="{poly_pts}" fill="none" stroke="#10b981" '
            f'stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>\n'
            f'  <text x="{pad_l}" y="{height - 10}" fill="#94a3b8" font-size="11">{first_lbl}</text>\n'
            f'  <text x="{width - pad_r}" y="{height - 10}" fill="#94a3b8" '
            f'text-anchor="end" font-size="11">{last_lbl}</text>\n'
            f"</svg>"
        )

    @staticmethod
    def _render_uptime_bars(cells: Sequence[DailyUptimeCell]) -> str:
        bars: List[str] = []
        for cell in cells:
            if cell.uptime_pct is None:
                cls = "bar-nodata"
                tip = f"{cell.date_iso}: No telemetry"
            elif cell.uptime_pct >= 99.9:
                cls = "bar-ok"
                tip = f"{cell.date_iso}: {cell.uptime_pct:.3f}% (SLA Met)"
            elif cell.uptime_pct >= 99.0:
                cls = "bar-warn"
                tip = f"{cell.date_iso}: {cell.uptime_pct:.3f}% (Degraded)"
            else:
                cls = "bar-down"
                tip = f"{cell.date_iso}: {cell.uptime_pct:.3f}% (Outage)"
            bars.append(f'<span class="u-bar {cls}" title="{html.escape(tip)}"></span>')
        return "".join(bars)

    def render_html(self, data: WarRoomData, p95_threshold_ms: float = 250.0) -> str:
        """Render a complete, self-contained HTML5 status war-room document."""
        esc_title = html.escape(data.title)
        esc_ts = html.escape(data.generated_at_iso)

        cards_html: List[str] = []
        for sla in data.sla_summaries:
            badge_cls = "ok" if sla.availability_pct >= sla.target_sla_pct else "crit"
            badge_txt = "SLA MET" if badge_cls == "ok" else "BUDGET BURN"
            cards_html.append(
                f'<div class="card">'
                f'<div class="card-head"><strong>{html.escape(sla.target)}</strong>'
                f'<span class="badge {badge_cls}">{badge_txt}</span></div>'
                f'<div class="metric">{sla.availability_pct:.3f}%</div>'
                f'<div class="sub">Budget Left: {sla.budget_remaining_pct:.1f}% '
                f'({sla.estimated_downtime_minutes:.1f}/{sla.monthly_budget_minutes:.1f} min)</div>'
                f'<div class="sub">p50 {sla.p50_ms:.1f}ms | p95 {sla.p95_ms:.1f}ms | '
                f'p99 {sla.p99_ms:.1f}ms</div>'
                f"</div>"
            )

        inc_rows: List[str] = []
        for inc in data.incidents:
            sev = html.escape(str(inc.get("severity", "INFO")))
            inc_rows.append(
                f"<tr>"
                f"<td>{html.escape(str(inc.get('ts', '')))}</td>"
                f"<td>{html.escape(str(inc.get('target', '')))}</td>"
                f'<td><span class="sev sev-{sev.lower()}">{sev}</span></td>'
                f"<td>{html.escape(str(inc.get('summary', '')))}</td>"
                f"</tr>"
            )
        if not inc_rows:
            inc_rows.append(
                '<tr><td colspan="4" class="muted">No incidents recorded in window.</td></tr>'
            )

        svg_chart = self._render_latency_svg(data.latency_points_ms, p95_threshold_ms)
        bars_html = self._render_uptime_bars(data.daily_uptime)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{esc_title}</title>
<style>
  :root {{
    --bg: #020617; --panel: #0f172a; --border: #1e293b;
    --text: #f8fafc; --muted: #94a3b8;
    --ok: #10b981; --warn: #f59e0b; --crit: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1020px; margin: 0 auto; }}
  header {{ display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 22px; }}
  h1 {{ margin: 0; font-size: 1.45rem; letter-spacing: 0.01em; }}
  .ts {{ color: var(--muted); font-size: 0.85rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin-bottom: 24px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }}
  .card-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }}
  .metric {{ font-size: 1.8rem; font-weight: 700; color: var(--ok); }}
  .sub {{ font-size: 0.82rem; color: var(--muted); margin-top: 4px; }}
  .badge {{ font-size: 0.72rem; font-weight: 700; padding: 3px 8px; border-radius: 999px; }}
  .badge.ok {{ background: rgba(16,185,129,0.16); color: var(--ok); }}
  .badge.crit {{ background: rgba(239,68,68,0.16); color: var(--crit); }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 22px; }}
  .panel h2 {{ margin: 0 0 12px 0; font-size: 1.05rem; color: #e2e8f0; }}
  .bars {{ display: flex; gap: 3px; align-items: stretch; height: 34px; }}
  .u-bar {{ flex: 1; border-radius: 2px; min-width: 4px; }}
  .bar-ok {{ background: var(--ok); }}
  .bar-warn {{ background: var(--warn); }}
  .bar-down {{ background: var(--crit); }}
  .bar-nodata {{ background: #334155; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  .sev {{ font-size: 0.72rem; font-weight: 700; padding: 2px 7px; border-radius: 4px; }}
  .sev-critical {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .sev-warning {{ background: rgba(245,158,11,0.2); color: #fcd34d; }}
  .sev-info {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
  .muted {{ color: var(--muted); text-align: center; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>{esc_title}</h1>
    <div class="ts">Snapshot UTC: {esc_ts}</div>
  </header>
  <section class="grid">
    {"".join(cards_html)}
  </section>
  <section class="panel">
    <h2>90-Day Availability Heatmap</h2>
    <div class="bars">{bars_html}</div>
  </section>
  <section class="panel">
    <h2>Latency Telemetry &amp; p95 SLA Gate</h2>
    {svg_chart}
  </section>
  <section class="panel">
    <h2>Incident Timeline</h2>
    <table>
      <thead><tr><th>Timestamp</th><th>Target</th><th>Severity</th><th>Summary</th></tr></thead>
      <tbody>{"".join(inc_rows)}</tbody>
    </table>
  </section>
</div>
</body>
</html>
"""

    def write_war_room(
        self,
        output_path: pathlib.Path,
        data: WarRoomData,
        p95_threshold_ms: float = 250.0,
    ) -> pathlib.Path:
        """Atomically write the rendered HTML war-room file via rename."""
        output_path.parent.mkdir(parents=True, exist_ok=True)
        rendered = self.render_html(data, p95_threshold_ms=p95_threshold_ms)
        tmp_path = output_path.with_suffix(".tmp")
        tmp_path.write_text(rendered, encoding="utf-8")
        os.replace(tmp_path, output_path)
        return output_path
