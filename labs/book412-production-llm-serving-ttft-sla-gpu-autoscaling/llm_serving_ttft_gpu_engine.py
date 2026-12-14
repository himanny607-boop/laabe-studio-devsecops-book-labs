#!/usr/bin/env python3
"""TTFT latency budget planner, KV-cache memory capacity engine & GPU autoscaling queue controller."""
from __future__ import annotations

import math
from typing import Any


class TtftLatencyBudgetPlanner:
    """Computes end-to-end TTFT (queue + prefix-adjusted prefill + first decode) against SLA."""

    def evaluate(
        self,
        prompt_tokens: int,
        prefix_hit_ratio: float,
        prefill_tokens_per_sec: float,
        queue_wait_ms: float,
        network_overhead_ms: float = 28.0,
        sla_ms: float = 450.0,
    ) -> dict[str, Any]:
        if prompt_tokens <= 0 or prefill_tokens_per_sec <= 0 or queue_wait_ms < 0 or sla_ms <= 0:
            raise ValueError("Invalid token, throughput, or latency inputs")
        if not (0.0 <= prefix_hit_ratio <= 0.98):
            raise ValueError("prefix_hit_ratio must be in [0.0, 0.98]")

        uncached_tokens = max(1.0, prompt_tokens * (1.0 - prefix_hit_ratio))
        prefill_ms = (uncached_tokens / prefill_tokens_per_sec) * 1000.0
        total_ttft_ms = round(queue_wait_ms + prefill_ms + network_overhead_ms, 2)
        return {
            "uncached_prefill_tokens": round(uncached_tokens, 1),
            "prefill_compute_ms": round(prefill_ms, 2),
            "projected_ttft_ms": total_ttft_ms,
            "sla_ms": sla_ms,
            "within_sla": total_ttft_ms <= sla_ms,
            "headroom_ms": round(sla_ms - total_ttft_ms, 2),
        }


class KvCacheMemoryCapacityEngine:
    """Models KV-cache GPU VRAM budget, block concurrency, and preemption safety margin."""

    def evaluate(
        self,
        total_vram_gb: float,
        model_weights_gb: float,
        kv_mb_per_token: float,
        avg_context_tokens: int,
        target_concurrency: int,
    ) -> dict[str, Any]:
        if total_vram_gb <= model_weights_gb or kv_mb_per_token <= 0 or avg_context_tokens <= 0 or target_concurrency <= 0:
            raise ValueError("Invalid VRAM, model weights, or concurrency parameters")

        activation_reserve_gb = 3.5
        kv_budget_gb = max(0.5, total_vram_gb - model_weights_gb - activation_reserve_gb)
        per_req_kv_gb = (avg_context_tokens * kv_mb_per_token) / 1024.0
        max_concurrent_reqs = int(kv_budget_gb // per_req_kv_gb)
        utilization_pct = round(min(100.0, (target_concurrency * per_req_kv_gb) / kv_budget_gb * 100.0), 2)
        return {
            "kv_budget_gb": round(kv_budget_gb, 2),
            "per_request_kv_gb": round(per_req_kv_gb, 4),
            "max_concurrent_requests": max_concurrent_reqs,
            "projected_kv_utilization_pct": utilization_pct,
            "preemption_safe": target_concurrency <= max_concurrent_reqs and utilization_pct <= 88.0,
        }


class GpuAutoscalingQueueController:
    """Calculates required GPU replicas from RPS, queue depth, KV pressure & cold-start warm buffer."""

    def plan_replicas(
        self,
        incoming_rps: float,
        per_replica_rps: float,
        kv_utilization_pct: float,
        queue_depth: int,
        min_replicas: int = 2,
        max_replicas: int = 32,
        scale_up_kv_threshold: float = 75.0,
    ) -> dict[str, Any]:
        if incoming_rps < 0 or per_replica_rps <= 0 or min_replicas < 1 or max_replicas < min_replicas:
            raise ValueError("Invalid autoscaling capacity inputs")

        base_needed = math.ceil(incoming_rps / per_replica_rps)
        kv_pressure_bump = 1 if kv_utilization_pct >= scale_up_kv_threshold else 0
        queue_pressure_bump = math.ceil(queue_depth / 20.0) if queue_depth > 10 else 0
        raw_desired = base_needed + kv_pressure_bump + queue_pressure_bump
        desired = max(min_replicas, min(max_replicas, raw_desired))
        return {
            "desired_replicas": desired,
            "base_throughput_replicas": base_needed,
            "kv_pressure_bump": kv_pressure_bump,
            "queue_pressure_bump": queue_pressure_bump,
            "saturated_at_max": raw_desired > max_replicas,
            "action": "scale_out" if desired > min_replicas else "hold_warm_baseline",
        }
