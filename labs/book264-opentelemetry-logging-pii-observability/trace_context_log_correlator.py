#!/usr/bin/env python3
"""
Book264 Lab Module 2: W3C TraceContext Propagator, Trace-Correlated Structured JSON Logger,
Metric Cardinality Governor, Span Critical-Path Analyzer & SLO Burn-Rate Alert Engine.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
import re
import secrets
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


TRACEPARENT_RE = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
FORBIDDEN_METRIC_KEYS = frozenset({"user_id", "customer_id", "email", "request_id", "trace_id", "span_id", "raw_url", "ip_address"})


@dataclass(frozen=True)
class TraceContext:
    version: str
    trace_id: str
    span_id: str
    trace_flags: str

    @property
    def sampled(self) -> bool:
        return (int(self.trace_flags, 16) & 1) == 1

    def to_traceparent(self) -> str:
        return f"{self.version}-{self.trace_id}-{self.span_id}-{self.trace_flags}"

    def child_context(self, new_span_id: str | None = None) -> "TraceContext":
        sid = new_span_id or secrets.token_hex(8)
        if not re.fullmatch(r"[0-9a-f]{16}", sid) or sid == "0" * 16:
            raise ValueError(f"Invalid child span_id: {sid!r}")
        return TraceContext(version=self.version, trace_id=self.trace_id, span_id=sid, trace_flags=self.trace_flags)


def parse_traceparent(header_value: str) -> TraceContext:
    m = TRACEPARENT_RE.match(header_value.strip())
    if not m:
        raise ValueError(f"Malformed W3C traceparent header: {header_value!r}")
    ver, tid, sid, flags = m.groups()
    if ver == "ff":
        raise ValueError("Invalid W3C traceparent version 'ff'")
    if tid == "0" * 32:
        raise ValueError("Invalid all-zero trace_id")
    if sid == "0" * 16:
        raise ValueError("Invalid all-zero span_id")
    return TraceContext(version=ver, trace_id=tid, span_id=sid, trace_flags=flags)


def new_root_trace_context(sampled: bool = True) -> TraceContext:
    return TraceContext(
        version="00",
        trace_id=secrets.token_hex(16),
        span_id=secrets.token_hex(8),
        trace_flags="01" if sampled else "00",
    )


class StructuredJSONLogger:
    """Emits single-line UTC ISO-8601 JSON logs automatically correlated with W3C trace_id/span_id."""

    def __init__(self, service_name: str, service_version: str, environment: str = "production") -> None:
        self.service_name = service_name
        self.service_version = service_version
        self.environment = environment

    def format_record(
        self,
        level: str,
        event: str,
        *,
        ctx: TraceContext | None = None,
        attributes: dict[str, Any] | None = None,
        timestamp_utc: str | None = None,
    ) -> str:
        ts = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        rec: dict[str, Any] = {
            "timestamp": ts,
            "severity": level.upper(),
            "event": event,
            "service.name": self.service_name,
            "service.version": self.service_version,
            "deployment.environment": self.environment,
        }
        if ctx is not None:
            rec["trace_id"] = ctx.trace_id
            rec["span_id"] = ctx.span_id
            rec["trace_flags"] = ctx.trace_flags
        if attributes:
            rec["attributes"] = dict(attributes)
        return json.dumps(rec, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class SpanRecord:
    span_id: str
    parent_span_id: str | None
    name: str
    service: str
    start_ms: float
    duration_ms: float
    status: str = "OK"  # OK | ERROR
    attributes: dict[str, Any] = field(default_factory=dict)


def analyze_span_tree(spans: list[SpanRecord]) -> dict[str, Any]:
    if not spans:
        return {"span_count": 0, "error_spans": 0, "total_duration_ms": 0.0, "bottleneck_span": None, "orphan_spans": []}
    by_id = {s.span_id: s for s in spans}
    orphans = [s.span_id for s in spans if s.parent_span_id is not None and s.parent_span_id not in by_id]
    min_start = min(s.start_ms for s in spans)
    max_end = max(s.start_ms + s.duration_ms for s in spans)
    bottleneck = max(spans, key=lambda s: s.duration_ms)
    err_count = sum(1 for s in spans if s.status.upper() == "ERROR")
    return {
        "span_count": len(spans),
        "error_spans": err_count,
        "total_duration_ms": round(max_end - min_start, 2),
        "bottleneck_span": bottleneck.name,
        "bottleneck_duration_ms": bottleneck.duration_ms,
        "orphan_spans": sorted(orphans),
    }


class MetricCardinalityGovernor:
    """Blocks high-cardinality label keys and enforces an LRU series cap per metric."""

    def __init__(self, max_series: int = 1000) -> None:
        if max_series <= 0:
            raise ValueError("max_series must be positive")
        self.max_series = max_series
        self._series: OrderedDict[tuple[str, tuple[tuple[str, str], ...]], float] = OrderedDict()
        self.dropped_high_cardinality = 0
        self.evicted_series = 0

    def record(self, metric_name: str, labels: dict[str, str], value: float) -> dict[str, Any]:
        bad_keys = sorted(k for k in labels if k.lower() in FORBIDDEN_METRIC_KEYS)
        if bad_keys:
            self.dropped_high_cardinality += 1
            return {"accepted": False, "reason": f"forbidden_high_cardinality_labels:{bad_keys}", "active_series": len(self._series)}

        key = (metric_name, tuple(sorted((k, str(v)) for k, v in labels.items())))
        if key in self._series:
            self._series.move_to_end(key)
            self._series[key] = value
        else:
            if len(self._series) >= self.max_series:
                self._series.popitem(last=False)
                self.evicted_series += 1
            self._series[key] = value
        return {"accepted": True, "reason": "ok", "active_series": len(self._series)}


def evaluate_slo_burn_rate(
    *,
    slo_target: float,
    short_window_error_rate: float,
    long_window_error_rate: float,
    fast_burn_threshold: float = 14.4,
    slow_burn_threshold: float = 6.0,
) -> dict[str, Any]:
    error_budget = max(1e-9, 1.0 - slo_target)
    short_burn = round(short_window_error_rate / error_budget, 2)
    long_burn = round(long_window_error_rate / error_budget, 2)
    if short_burn >= fast_burn_threshold and long_burn >= fast_burn_threshold:
        severity = "PAGE_CRITICAL"
    elif short_burn >= slow_burn_threshold and long_burn >= slow_burn_threshold:
        severity = "TICKET_HIGH"
    else:
        severity = "OK"
    return {
        "slo_target": slo_target,
        "error_budget": round(error_budget, 6),
        "short_burn_rate": short_burn,
        "long_burn_rate": long_burn,
        "alert_severity": severity,
    }
