#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 395 Companion Lab (Lab #150): Kafka Partition Backpressure, SQS Visibility & DLQ Replay Engine
Pure Python 3.11+ deterministic resilience calculators. Zero third-party dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


class UnsafeEventResilienceError(ValueError):
    """Raised when strict Kafka/SQS/DLQ safety floors or backpressure bounds are violated."""


@dataclass(frozen=True)
class PartitionTrafficSample:
    partition_id: int
    messages_per_sec: float


class PartitionBackpressurePlanner:
    """Computes Kafka partition skew, catch-up drain latency, and minimum safe partition count."""

    def analyze(
        self,
        samples: List[PartitionTrafficSample],
        per_consumer_capacity_mps: float,
        current_backlog_msgs: int,
        strict: bool = True,
    ) -> Dict[str, Any]:
        if not samples or per_consumer_capacity_mps <= 0.0:
            raise UnsafeEventResilienceError("Samples must be non-empty and consumer capacity > 0")
        rates = [s.messages_per_sec for s in samples]
        total_rate = sum(rates)
        if total_rate <= 0.0:
            raise UnsafeEventResilienceError("Aggregate topic throughput must be > 0")
        mean_rate = total_rate / len(samples)
        max_rate = max(rates)
        skew_pct = ((max_rate - mean_rate) / max_rate) * 100.0 if max_rate > 0 else 0.0
        total_capacity = len(samples) * per_consumer_capacity_mps
        net_drain_mps = total_capacity - total_rate
        catchup_sec = (current_backlog_msgs / net_drain_mps) if net_drain_mps > 0 else float("inf")
        recommended_partitions = max(len(samples), int((total_rate * 1.5) // per_consumer_capacity_mps) + 1)
        if strict and (skew_pct > 25.0 or net_drain_mps <= 0.0):
            raise UnsafeEventResilienceError(
                f"Unsafe partition topology: skew={skew_pct:.1f}% drain_mps={net_drain_mps:.1f}"
            )
        return {
            "partition_count": len(samples),
            "total_rate_mps": round(total_rate, 2),
            "skew_pct": round(skew_pct, 2),
            "net_drain_mps": round(net_drain_mps, 2),
            "catchup_seconds": round(catchup_sec, 2) if catchup_sec != float("inf") else 999999.0,
            "recommended_partitions": recommended_partitions,
        }


class SqsVisibilityAndDlqCalculator:
    """Evaluates SQS VisibilityTimeout safety ratio, retry amplification, and poison-pill quarantine speed."""

    def evaluate(
        self,
        p99_handler_seconds: float,
        visibility_timeout_seconds: float,
        max_receive_count: int,
        strict: bool = True,
    ) -> Dict[str, Any]:
        if p99_handler_seconds <= 0.0 or visibility_timeout_seconds <= 0.0:
            raise UnsafeEventResilienceError("Handler duration and visibility timeout must be > 0")
        ratio = visibility_timeout_seconds / p99_handler_seconds
        duplicate_risk_high = ratio < 6.0
        retry_storm_multiplier = max(1, max_receive_count)
        if strict and (duplicate_risk_high or max_receive_count > 5 or max_receive_count < 1):
            raise UnsafeEventResilienceError(
                f"Unsafe SQS visibility/redrive config: ratio={ratio:.2f} maxReceiveCount={max_receive_count}"
            )
        return {
            "visibility_ratio": round(ratio, 2),
            "duplicate_risk_high": duplicate_risk_high,
            "max_receive_count": max_receive_count,
            "retry_storm_multiplier": retry_storm_multiplier,
            "quarantine_safe": not duplicate_risk_high and 1 <= max_receive_count <= 5,
        }


class ConsumerIdempotencyAndReplayEngine:
    """Simulates deduplicated outbox/DLQ replay batches and computes readiness score."""

    def simulate_replay(
        self,
        dlq_messages: List[str],
        already_processed_keys: set[str],
        poison_keys: set[str],
        replay_rate_limit_mps: float,
    ) -> Dict[str, Any]:
        total = len(dlq_messages)
        if total == 0 or replay_rate_limit_mps <= 0.0:
            return {
                "total_dlq": total,
                "replayed_count": 0,
                "dedup_skipped": 0,
                "quarantined_poison": 0,
                "estimated_replay_sec": 0.0,
                "resilience_readiness_score_pct": 100.0 if total > 0 else 0.0,
            }
        seen_batch: set[str] = set()
        replayed = 0
        dedup_skipped = 0
        quarantined = 0
        for key in dlq_messages:
            if key in poison_keys:
                quarantined += 1
            elif key in already_processed_keys or key in seen_batch:
                dedup_skipped += 1
            else:
                seen_batch.add(key)
                replayed += 1

        # High deduplication/quarantine discipline keeps downstream DB safe
        effective_handled = replayed + dedup_skipped + quarantined
        integrity_pct = (effective_handled / total) * 100.0
        # Penalize if poison pills exceed 20% of batch
        poison_ratio_pct = (quarantined / total) * 100.0
        score = max(0.0, min(100.0, round(integrity_pct - max(0.0, poison_ratio_pct - 10.0) * 1.5, 2)))
        return {
            "total_dlq": total,
            "replayed_count": replayed,
            "dedup_skipped": dedup_skipped,
            "quarantined_poison": quarantined,
            "estimated_replay_sec": round(replayed / replay_rate_limit_mps, 2),
            "resilience_readiness_score_pct": score,
        }
