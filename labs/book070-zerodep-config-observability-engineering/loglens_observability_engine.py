#!/usr/bin/env python3
"""
loglens_observability_engine.py — Zero-Dependency JSONL Structured Logging,
PII Redaction, Exact & Bucketed Percentile Latency Profiling, SLO Error Budget
Calculation, and Offline Anomaly Detection.

Pure Python 3.11+ Standard Library implementation accompanying:
  Book70: Zero-Dependency Config & Observability Engineering (Laabe Studio)
"""

from __future__ import annotations

import argparse
import json
import math
import re
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

__all__ = [
    "LogRecord",
    "IngestStats",
    "LatencySummary",
    "SLOReport",
    "AnomalyEvent",
    "ObservabilitySnapshot",
    "HDRBucketHistogram",
    "redact_pii_text",
    "redact_record_payload",
    "parse_iso_timestamp",
    "stream_jsonl",
    "exact_percentile",
    "summarize_latencies",
    "evaluate_slo",
    "detect_latency_anomalies",
    "analyze_jsonl_stream",
    "correlate_trace",
    "main",
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
BEARER_RE = re.compile(r"\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
IPV4_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.)(\d{1,3}\.\d{1,3})\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,16}\b")

SENSITIVE_JSON_KEYS = {
    "authorization",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "cookie",
    "set-cookie",
    "ssn",
    "credit_card",
}


@dataclass(frozen=True)
class LogRecord:
    ts: datetime
    level: str
    service: str
    route: str
    status: int
    latency_ms: float
    trace_id: str = ""
    message: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class IngestStats:
    total_lines: int = 0
    parsed_records: int = 0
    malformed_lines: int = 0
    skipped_blank_lines: int = 0
    pii_redactions: int = 0


@dataclass(frozen=True)
class LatencySummary:
    count: int
    min_ms: float
    mean_ms: float
    p50_ms: float
    p90_ms: float
    p95_ms: float
    p99_ms: float
    p999_ms: float
    max_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "count": self.count,
            "min_ms": round(self.min_ms, 3),
            "mean_ms": round(self.mean_ms, 3),
            "p50_ms": round(self.p50_ms, 3),
            "p90_ms": round(self.p90_ms, 3),
            "p95_ms": round(self.p95_ms, 3),
            "p99_ms": round(self.p99_ms, 3),
            "p999_ms": round(self.p999_ms, 3),
            "max_ms": round(self.max_ms, 3),
        }


@dataclass(frozen=True)
class SLOReport:
    availability_target: float
    latency_p99_budget_ms: float
    total_requests: int
    error_requests: int
    observed_availability: float
    observed_p99_ms: float
    error_budget_consumed_ratio: float
    burn_rate: float
    passed: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "availability_target": self.availability_target,
            "latency_p99_budget_ms": self.latency_p99_budget_ms,
            "total_requests": self.total_requests,
            "error_requests": self.error_requests,
            "observed_availability": round(self.observed_availability, 6),
            "observed_p99_ms": round(self.observed_p99_ms, 3),
            "error_budget_consumed_ratio": round(self.error_budget_consumed_ratio, 4),
            "burn_rate": round(self.burn_rate, 3),
            "passed": self.passed,
        }


@dataclass(frozen=True)
class AnomalyEvent:
    ts: str
    service: str
    route: str
    trace_id: str
    latency_ms: float
    modified_z_score: float
    baseline_median_ms: float


@dataclass
class ObservabilitySnapshot:
    ingest: IngestStats
    overall_latency: LatencySummary
    by_route: Dict[str, LatencySummary]
    status_classes: Dict[str, int]
    level_counts: Dict[str, int]
    slo: SLOReport
    anomalies: List[AnomalyEvent]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ingest": {
                "total_lines": self.ingest.total_lines,
                "parsed_records": self.ingest.parsed_records,
                "malformed_lines": self.ingest.malformed_lines,
                "skipped_blank_lines": self.ingest.skipped_blank_lines,
                "pii_redactions": self.ingest.pii_redactions,
            },
            "overall_latency": self.overall_latency.to_dict(),
            "by_route": {k: v.to_dict() for k, v in sorted(self.by_route.items())},
            "status_classes": dict(sorted(self.status_classes.items())),
            "level_counts": dict(sorted(self.level_counts.items())),
            "slo": self.slo.to_dict(),
            "anomalies": [
                {
                    "ts": a.ts,
                    "service": a.service,
                    "route": a.route,
                    "trace_id": a.trace_id,
                    "latency_ms": round(a.latency_ms, 3),
                    "modified_z_score": round(a.modified_z_score, 3),
                    "baseline_median_ms": round(a.baseline_median_ms, 3),
                }
                for a in self.anomalies
            ],
        }


class HDRBucketHistogram:
    """
    Bounded-memory logarithmic-linear bucketed histogram for streaming
    high-volume latency telemetry (O(1) memory, zero dependencies).
    """

    def __init__(self, boundaries_ms: Optional[Sequence[float]] = None) -> None:
        if boundaries_ms is None:
            # Fine-grained 0.5ms..10000ms buckets
            boundaries_ms = (
                1.0, 2.0, 5.0, 10.0, 15.0, 20.0, 30.0, 50.0, 75.0,
                100.0, 150.0, 200.0, 300.0, 500.0, 750.0, 1000.0,
                1500.0, 2000.0, 3000.0, 5000.0, 10000.0,
            )
        self.boundaries: Tuple[float, ...] = tuple(sorted(float(b) for b in boundaries_ms))
        self.counts: List[int] = [0] * (len(self.boundaries) + 1)
        self.total: int = 0
        self.max_observed: float = 0.0

    def observe(self, value_ms: float) -> None:
        v = max(0.0, float(value_ms))
        self.total += 1
        if v > self.max_observed:
            self.max_observed = v
        for idx, upper in enumerate(self.boundaries):
            if v <= upper:
                self.counts[idx] += 1
                return
        self.counts[-1] += 1

    def quantile(self, q: float) -> float:
        if self.total == 0:
            return 0.0
        q = min(max(q, 0.0), 1.0)
        target = q * self.total
        cumulative = 0
        prev_bound = 0.0
        for idx, count in enumerate(self.counts):
            cumulative += count
            upper = self.boundaries[idx] if idx < len(self.boundaries) else self.max_observed
            if cumulative >= target and count > 0:
                within = (target - (cumulative - count)) / count
                return prev_bound + within * max(0.0, upper - prev_bound)
            prev_bound = upper
        return self.max_observed


def redact_pii_text(text: str) -> Tuple[str, int]:
    """Redact emails, Bearer tokens, JWTs, IPv4 host octets, and payment card sequences."""
    hits = 0

    def _sub(pattern: re.Pattern[str], repl: Any, current: str) -> str:
        nonlocal hits
        updated, n = pattern.subn(repl, current)
        hits += n
        return updated

    out = text
    out = _sub(JWT_RE, "[REDACTED_JWT]", out)
    out = _sub(BEARER_RE, r"\1[REDACTED_TOKEN]", out)
    out = _sub(EMAIL_RE, "[REDACTED_EMAIL]", out)
    out = _sub(IPV4_RE, r"\1x.x", out)
    out = _sub(CARD_RE, "[REDACTED_CARD]", out)
    return out, hits


def redact_record_payload(obj: Any) -> Tuple[Any, int]:
    """Recursively redact sensitive keys and PII strings inside structured JSON payloads."""
    total_hits = 0
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_JSON_KEYS:
                cleaned[k] = "[REDACTED_SECRET]"
                total_hits += 1
            else:
                cv, h = redact_record_payload(v)
                cleaned[k] = cv
                total_hits += h
        return cleaned, total_hits
    if isinstance(obj, list):
        cleaned_list = []
        for item in obj:
            ci, h = redact_record_payload(item)
            cleaned_list.append(ci)
            total_hits += h
        return cleaned_list, total_hits
    if isinstance(obj, str):
        return redact_pii_text(obj)
    return obj, 0


def parse_iso_timestamp(raw: Any) -> datetime:
    if isinstance(raw, (int, float)):
        return datetime.fromtimestamp(float(raw), tz=timezone.utc)
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("empty timestamp")
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def stream_jsonl(
    lines: Iterable[str],
    stats: Optional[IngestStats] = None,
    *,
    redact_pii: bool = True,
) -> Iterator[LogRecord]:
    """
    Fault-tolerant streaming parser for JSONL telemetry logs.
    Malformed lines increment stats.malformed_lines without crashing the pipeline.
    """
    if stats is None:
        stats = IngestStats()

    for raw_line in lines:
        stats.total_lines += 1
        stripped = raw_line.strip()
        if not stripped:
            stats.skipped_blank_lines += 1
            continue
        try:
            payload = json.loads(stripped)
            if not isinstance(payload, dict):
                stats.malformed_lines += 1
                continue
        except json.JSONDecodeError:
            stats.malformed_lines += 1
            continue

        if redact_pii:
            payload, hits = redact_record_payload(payload)
            stats.pii_redactions += hits

        try:
            ts = parse_iso_timestamp(payload.get("ts") or payload.get("timestamp"))
            latency_raw = payload.get("latency_ms", payload.get("duration_ms"))
            if latency_raw is None:
                raise ValueError("missing latency_ms")
            latency_ms = float(latency_raw)
            if latency_ms < 0 or math.isnan(latency_ms) or math.isinf(latency_ms):
                raise ValueError("invalid latency")
            status = int(payload.get("status", 200))
        except (ValueError, TypeError):
            stats.malformed_lines += 1
            continue

        level = str(payload.get("level", "INFO")).upper()
        service = str(payload.get("service", "unknown"))
        route = str(payload.get("route", payload.get("path", "/")))
        trace_id = str(payload.get("trace_id", payload.get("request_id", "")))
        message = str(payload.get("msg", payload.get("message", "")))

        known = {"ts", "timestamp", "level", "service", "route", "path", "status", "latency_ms", "duration_ms", "trace_id", "request_id", "msg", "message"}
        extra = {k: v for k, v in payload.items() if k not in known}

        stats.parsed_records += 1
        yield LogRecord(
            ts=ts,
            level=level,
            service=service,
            route=route,
            status=status,
            latency_ms=latency_ms,
            trace_id=trace_id,
            message=message,
            extra=extra,
        )


def exact_percentile(sorted_values: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile (NIST / Type-7 R7) on a sorted sequence."""
    n = len(sorted_values)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_values[0])
    p = min(max(pct, 0.0), 100.0) / 100.0
    pos = p * (n - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(sorted_values[lo])
    frac = pos - lo
    return float(sorted_values[lo] + frac * (sorted_values[hi] - sorted_values[lo]))


def summarize_latencies(values: Sequence[float]) -> LatencySummary:
    if not values:
        return LatencySummary(0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    sv = sorted(float(v) for v in values)
    return LatencySummary(
        count=len(sv),
        min_ms=sv[0],
        mean_ms=sum(sv) / len(sv),
        p50_ms=exact_percentile(sv, 50.0),
        p90_ms=exact_percentile(sv, 90.0),
        p95_ms=exact_percentile(sv, 95.0),
        p99_ms=exact_percentile(sv, 99.0),
        p999_ms=exact_percentile(sv, 99.9),
        max_ms=sv[-1],
    )


def evaluate_slo(
    records: Sequence[LogRecord],
    *,
    availability_target: float = 0.999,
    latency_p99_budget_ms: float = 250.0,
) -> SLOReport:
    """Evaluate availability and tail-latency SLO compliance plus error budget burn rate."""
    total = len(records)
    if total == 0:
        return SLOReport(
            availability_target=availability_target,
            latency_p99_budget_ms=latency_p99_budget_ms,
            total_requests=0,
            error_requests=0,
            observed_availability=1.0,
            observed_p99_ms=0.0,
            error_budget_consumed_ratio=0.0,
            burn_rate=0.0,
            passed=True,
        )

    errors = sum(1 for r in records if r.status >= 500 or r.level in ("ERROR", "CRITICAL", "FATAL"))
    availability = (total - errors) / total
    error_rate = errors / total
    allowed_error_rate = max(1e-9, 1.0 - availability_target)
    consumed_ratio = error_rate / allowed_error_rate
    burn_rate = consumed_ratio

    lat_summary = summarize_latencies([r.latency_ms for r in records])
    passed = (availability >= availability_target) and (lat_summary.p99_ms <= latency_p99_budget_ms)

    return SLOReport(
        availability_target=availability_target,
        latency_p99_budget_ms=latency_p99_budget_ms,
        total_requests=total,
        error_requests=errors,
        observed_availability=availability,
        observed_p99_ms=lat_summary.p99_ms,
        error_budget_consumed_ratio=consumed_ratio,
        burn_rate=burn_rate,
        passed=passed,
    )


def detect_latency_anomalies(
    records: Sequence[LogRecord],
    *,
    z_threshold: float = 3.5,
    min_samples: int = 8,
) -> List[AnomalyEvent]:
    """
    Robust per-route latency anomaly detection using Modified Z-Score
    (Median Absolute Deviation / Iglewicz-Hoaglin 0.6745 scaling).
    """
    grouped: Dict[Tuple[str, str], List[LogRecord]] = {}
    for rec in records:
        grouped.setdefault((rec.service, rec.route), []).append(rec)

    anomalies: List[AnomalyEvent] = []
    for (service, route), recs in sorted(grouped.items()):
        if len(recs) < min_samples:
            continue
        vals = [r.latency_ms for r in recs]
        med = statistics.median(vals)
        abs_devs = [abs(v - med) for v in vals]
        mad = statistics.median(abs_devs)
        if mad <= 1e-9:
            # Fallback to tiny floor so massive spikes against flat baseline still trigger
            mad = max(med * 0.05, 1.0)
        for r in recs:
            mod_z = 0.6745 * (r.latency_ms - med) / mad
            if mod_z >= z_threshold:
                anomalies.append(
                    AnomalyEvent(
                        ts=r.ts.isoformat(),
                        service=service,
                        route=route,
                        trace_id=r.trace_id,
                        latency_ms=r.latency_ms,
                        modified_z_score=mod_z,
                        baseline_median_ms=med,
                    )
                )
    anomalies.sort(key=lambda a: (-a.modified_z_score, a.ts))
    return anomalies


def correlate_trace(records: Sequence[LogRecord], trace_id: str) -> List[LogRecord]:
    """Return all spans/log events matching a trace_id ordered chronologically."""
    matched = [r for r in records if r.trace_id == trace_id]
    matched.sort(key=lambda r: r.ts)
    return matched


def analyze_jsonl_stream(
    lines: Iterable[str],
    *,
    availability_target: float = 0.999,
    latency_p99_budget_ms: float = 250.0,
    anomaly_z_threshold: float = 3.5,
    redact_pii: bool = True,
) -> ObservabilitySnapshot:
    stats = IngestStats()
    records = list(stream_jsonl(lines, stats=stats, redact_pii=redact_pii))

    overall = summarize_latencies([r.latency_ms for r in records])

    route_buckets: Dict[str, List[float]] = {}
    status_classes: Dict[str, int] = {}
    level_counts: Dict[str, int] = {}

    for rec in records:
        route_buckets.setdefault(rec.route, []).append(rec.latency_ms)
        sclass = f"{rec.status // 100}xx"
        status_classes[sclass] = status_classes.get(sclass, 0) + 1
        level_counts[rec.level] = level_counts.get(rec.level, 0) + 1

    by_route = {route: summarize_latencies(vals) for route, vals in route_buckets.items()}
    slo = evaluate_slo(
        records,
        availability_target=availability_target,
        latency_p99_budget_ms=latency_p99_budget_ms,
    )
    anomalies = detect_latency_anomalies(records, z_threshold=anomaly_z_threshold)

    return ObservabilitySnapshot(
        ingest=stats,
        overall_latency=overall,
        by_route=by_route,
        status_classes=status_classes,
        level_counts=level_counts,
        slo=slo,
        anomalies=anomalies,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="LogLens Zero-Dependency Offline JSONL Observability CLI")
    parser.add_argument("--log-file", required=True, type=Path, help="Path to JSONL log file")
    parser.add_argument("--availability-slo", type=float, default=0.999, help="Target availability (0..1)")
    parser.add_argument("--p99-budget-ms", type=float, default=250.0, help="Target p99 latency budget in ms")
    parser.add_argument("--json", action="store_true", help="Emit JSON snapshot")
    args = parser.parse_args(argv)

    with args.log_file.open("r", encoding="utf-8") as fh:
        snap = analyze_jsonl_stream(
            fh,
            availability_target=args.availability_slo,
            latency_p99_budget_ms=args.p99_budget_ms,
        )

    if args.json:
        print(json.dumps(snap.to_dict(), indent=2))
    else:
        status = "PASS" if snap.slo.passed else "BREACH"
        print(
            f"[LOGLENS {status}] parsed={snap.ingest.parsed_records} malformed={snap.ingest.malformed_lines} "
            f"p50={snap.overall_latency.p50_ms:.2f}ms p95={snap.overall_latency.p95_ms:.2f}ms "
            f"p99={snap.overall_latency.p99_ms:.2f}ms avail={snap.slo.observed_availability:.4%} "
            f"anomalies={len(snap.anomalies)}"
        )
    return 0 if snap.slo.passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
