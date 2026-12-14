#!/usr/bin/env python3
"""
Book295 Companion Lab -- Module 2: TraceID Consistent-Hash Router, Composite Tail-Sampling Engine,
Metric Cardinality Governor & Collector Memory Backpressure Governor.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import bisect
import hashlib
import re
from dataclasses import dataclass
from typing import Any


class ConsistentHashTraceRouter:
    """Routes spans by trace_id across tail-sampling gateway collectors via SHA-256 virtual-node ring."""

    def __init__(self, nodes: list[str], vnodes: int = 64) -> None:
        if not nodes:
            raise ValueError("nodes must be non-empty")
        if vnodes < 1:
            raise ValueError("vnodes must be >= 1")
        self.vnodes = vnodes
        self._nodes: list[str] = []
        self._ring_keys: list[int] = []
        self._ring_map: dict[int, str] = {}
        for n in sorted(set(nodes)):
            self.add_node(n)

    @staticmethod
    def _hash_int(key: str) -> int:
        return int.from_bytes(hashlib.sha256(key.encode("utf-8")).digest()[:8], "big")

    def add_node(self, node: str) -> None:
        if node in self._nodes:
            return
        self._nodes.append(node)
        for i in range(self.vnodes):
            h = self._hash_int(f"{node}#vn{i}")
            while h in self._ring_map:
                h += 1
            self._ring_map[h] = node
            bisect.insort(self._ring_keys, h)

    def remove_node(self, node: str) -> None:
        if node not in self._nodes:
            raise ValueError(f"Unknown node: {node}")
        if len(self._nodes) <= 1:
            raise ValueError("Cannot remove last gateway node")
        self._nodes.remove(node)
        new_keys: list[int] = []
        new_map: dict[int, str] = {}
        for k in self._ring_keys:
            if self._ring_map[k] != node:
                new_keys.append(k)
                new_map[k] = self._ring_map[k]
        self._ring_keys = new_keys
        self._ring_map = new_map

    def route_trace(self, trace_id: str) -> str:
        if not trace_id or not trace_id.strip():
            raise ValueError("trace_id required")
        h = self._hash_int(trace_id.strip())
        idx = bisect.bisect_left(self._ring_keys, h)
        if idx == len(self._ring_keys):
            idx = 0
        return self._ring_map[self._ring_keys[idx]]

    def route_batch(self, spans: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        buckets: dict[str, list[dict[str, Any]]] = {n: [] for n in self._nodes}
        for sp in spans:
            tid = str(sp.get("trace_id", ""))
            node = self.route_trace(tid)
            buckets[node].append(sp)
        return buckets


@dataclass(frozen=True)
class TraceSpan:
    trace_id: str
    span_id: str
    service: str
    duration_ms: float
    status: str = "OK"
    http_status: int = 200
    attributes: dict[str, Any] | None = None


class CompositeTailSamplingEngine:
    """Deterministic multi-policy OpenTelemetry tail sampler with memory-pressure shedding."""

    def __init__(
        self,
        latency_threshold_ms: float = 500.0,
        baseline_sample_rate: float = 0.05,
        max_buffered_traces: int = 10000,
        vip_tenants: set[str] | None = None,
    ) -> None:
        if latency_threshold_ms <= 0:
            raise ValueError("latency_threshold_ms must be > 0")
        if not (0.0 <= baseline_sample_rate <= 1.0):
            raise ValueError("baseline_sample_rate must be in [0.0, 1.0]")
        if max_buffered_traces < 1:
            raise ValueError("max_buffered_traces must be >= 1")
        self.latency_threshold_ms = latency_threshold_ms
        self.baseline_sample_rate = baseline_sample_rate
        self.max_buffered_traces = max_buffered_traces
        self.vip_tenants = set(vip_tenants or set())
        self._buffer: dict[str, list[TraceSpan]] = {}
        self.evicted_traces: int = 0
        self.memory_shed_mode: bool = False

    def ingest_span(self, span: TraceSpan) -> dict[str, Any]:
        if span.trace_id not in self._buffer and len(self._buffer) >= self.max_buffered_traces:
            oldest_tid = next(iter(self._buffer))
            del self._buffer[oldest_tid]
            self.evicted_traces += 1
        self._buffer.setdefault(span.trace_id, []).append(span)
        return {"buffered_traces": len(self._buffer), "evicted_traces": self.evicted_traces}

    @staticmethod
    def deterministic_unit_hash(trace_id: str) -> float:
        digest = hashlib.sha256(trace_id.encode("utf-8")).digest()
        val = int.from_bytes(digest[:8], "big")
        return val / float(1 << 64)

    def evaluate_trace(self, trace_id: str, spans: list[TraceSpan] | None = None) -> dict[str, Any]:
        sp_list = spans if spans is not None else self._buffer.pop(trace_id, [])
        if not sp_list:
            return {"trace_id": trace_id, "sampled": False, "policy": "EMPTY_TRACE", "span_count": 0}

        has_error = any(
            (s.status.upper() == "ERROR") or (s.http_status >= 500)
            for s in sp_list
        )
        max_dur = max(s.duration_ms for s in sp_list)
        has_security_or_vip = any(
            bool((s.attributes or {}).get("audit.critical"))
            or str((s.attributes or {}).get("tenant.id", "")) in self.vip_tenants
            for s in sp_list
        )

        if has_error:
            return {"trace_id": trace_id, "sampled": True, "policy": "ERROR_100PCT", "span_count": len(sp_list), "max_duration_ms": max_dur}
        if has_security_or_vip:
            return {"trace_id": trace_id, "sampled": True, "policy": "VIP_OR_AUDIT_100PCT", "span_count": len(sp_list), "max_duration_ms": max_dur}
        if max_dur >= self.latency_threshold_ms:
            return {"trace_id": trace_id, "sampled": True, "policy": "LATENCY_SLOW_100PCT", "span_count": len(sp_list), "max_duration_ms": max_dur}

        effective_rate = 0.0 if self.memory_shed_mode else self.baseline_sample_rate
        u = self.deterministic_unit_hash(trace_id)
        if effective_rate > 0.0 and u < effective_rate:
            return {"trace_id": trace_id, "sampled": True, "policy": "BASELINE_PROBABILISTIC", "span_count": len(sp_list), "max_duration_ms": max_dur}
        return {
            "trace_id": trace_id,
            "sampled": False,
            "policy": "MEMORY_SHED_DROP" if self.memory_shed_mode else "BASELINE_DROPPED",
            "span_count": len(sp_list),
            "max_duration_ms": max_dur,
        }


UUID_RX = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
EMAIL_RX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
IPV4_RX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
HIGH_CARD_KEY_NAMES = {"user_id", "request_id", "trace_id", "span_id", "email", "ip_address", "session_id", "uuid", "customer_id"}


class MetricCardinalityGovernor:
    """Guards active time-series cardinality per metric with high-cardinality key blocking and overflow bucketing."""

    def __init__(self, max_series_per_metric: int = 1000, blocked_keys: set[str] | None = None) -> None:
        if max_series_per_metric < 1:
            raise ValueError("max_series_per_metric must be >= 1")
        self.max_series_per_metric = max_series_per_metric
        self.blocked_keys = set(blocked_keys) if blocked_keys is not None else set(HIGH_CARD_KEY_NAMES)
        self._series: dict[str, set[tuple[tuple[str, str], ...]]] = {}
        self.dropped_label_events: int = 0
        self.overflow_events: int = 0

    @staticmethod
    def is_suspicious_value(val: str) -> bool:
        s = val.strip()
        if UUID_RX.match(s) or EMAIL_RX.match(s) or IPV4_RX.match(s):
            return True
        if len(s) >= 24 and re.fullmatch(r"[0-9a-fA-F\-]+", s):
            return True
        return False

    def record_metric(self, metric_name: str, labels: dict[str, Any]) -> dict[str, Any]:
        if not metric_name:
            raise ValueError("metric_name required")
        sanitized: list[tuple[str, str]] = []
        stripped_keys: list[str] = []
        for k in sorted(labels.keys()):
            v = str(labels[k])
            if k.lower() in self.blocked_keys or self.is_suspicious_value(v):
                stripped_keys.append(k)
                self.dropped_label_events += 1
            else:
                sanitized.append((k, v))
        key_tuple = tuple(sanitized)
        bucket = self._series.setdefault(metric_name, set())
        overflow = False
        if key_tuple not in bucket:
            if len(bucket) >= self.max_series_per_metric:
                overflow = True
                self.overflow_events += 1
                key_tuple = (("__cardinality__", "__overflow__"),)
            else:
                bucket.add(key_tuple)
        return {
            "metric": metric_name,
            "active_series": len(bucket),
            "overflow": overflow,
            "stripped_keys": stripped_keys,
            "effective_labels": dict(key_tuple),
        }

    @staticmethod
    def estimate_cartesian_series(label_cardinalities: dict[str, int]) -> int:
        total = 1
        for k, v in label_cardinalities.items():
            if v < 1:
                raise ValueError(f"Cardinality for {k} must be >= 1")
            total *= v
        return total


class CollectorMemoryBackpressureGovernor:
    """Models OpenTelemetry Collector memory_limiter + sending_queue backpressure states."""

    def __init__(
        self,
        limit_mib: int = 4096,
        spike_limit_mib: int = 1024,
        queue_capacity: int = 10000,
    ) -> None:
        if limit_mib <= 0 or spike_limit_mib <= 0 or spike_limit_mib >= limit_mib:
            raise ValueError("Invalid memory_limiter bounds")
        if queue_capacity < 1:
            raise ValueError("queue_capacity must be >= 1")
        self.limit_mib = limit_mib
        self.spike_limit_mib = spike_limit_mib
        self.soft_limit_mib = limit_mib - spike_limit_mib
        self.queue_capacity = queue_capacity

    def evaluate(self, current_rss_mib: float, queue_depth: int, persistent_queue_enabled: bool = True) -> dict[str, Any]:
        if current_rss_mib < 0 or queue_depth < 0:
            raise ValueError("Negative telemetry state")
        queue_util = queue_depth / float(self.queue_capacity)
        if current_rss_mib >= self.limit_mib:
            return {"action": "HARD_REFUSE_429", "gc_trigger": True, "queue_utilization": round(queue_util, 4), "reason": "RSS_AT_OR_ABOVE_HARD_LIMIT"}
        if current_rss_mib >= self.soft_limit_mib:
            return {"action": "SOFT_THROTTLE", "gc_trigger": True, "queue_utilization": round(queue_util, 4), "reason": "RSS_ABOVE_SOFT_LIMIT"}
        if queue_depth >= self.queue_capacity:
            act = "SPILL_PERSISTENT_QUEUE" if persistent_queue_enabled else "DROP_OLDEST_BATCH"
            return {"action": act, "gc_trigger": False, "queue_utilization": round(queue_util, 4), "reason": "SENDING_QUEUE_SATURATED"}
        return {"action": "ALLOW", "gc_trigger": False, "queue_utilization": round(queue_util, 4), "reason": "HEALTHY"}
