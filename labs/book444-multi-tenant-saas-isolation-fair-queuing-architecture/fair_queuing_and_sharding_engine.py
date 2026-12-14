#!/usr/bin/env python3
"""Shuffle-sharding blast-radius planner, Weighted Fair Queuing engine & micro-cent tenant COGS ledger."""
from __future__ import annotations

import hashlib
import math
from typing import Any


class ShuffleShardingBlastRadiusPlanner:
    """Computes deterministic shuffle-shard assignments and combinatorial blast-radius overlap."""

    def evaluate_sharding(
        self,
        total_workers: int,
        shard_size: int,
        tenants: list[str],
        max_blast_radius_pct: float = 12.5,
    ) -> dict[str, Any]:
        if total_workers < 4 or shard_size < 2 or shard_size >= total_workers or not tenants:
            raise ValueError("Valid total_workers, shard_size < total_workers, and non-empty tenants required")

        total_combos = math.comb(total_workers, shard_size)
        assignments: dict[str, list[int]] = {}
        for tid in tenants:
            clean = str(tid).strip()
            if not clean:
                raise ValueError("Tenant identifier cannot be empty")
            chosen: list[int] = []
            salt = 0
            while len(chosen) < shard_size:
                digest = hashlib.sha256(f"{clean}:{salt}".encode("utf-8")).digest()
                worker_idx = int.from_bytes(digest[:4], "big") % total_workers
                if worker_idx not in chosen:
                    chosen.append(worker_idx)
                salt += 1
            assignments[clean] = sorted(chosen)

        single_tenant_share_pct = round((shard_size / total_workers) * 100.0, 2)
        exact_collision_prob_pct = round((1.0 / total_combos) * 100.0, 4)
        return {
            "total_workers": total_workers,
            "shard_size": shard_size,
            "total_shuffle_combinations": total_combos,
            "single_tenant_worker_pct": single_tenant_share_pct,
            "exact_collision_probability_pct": exact_collision_prob_pct,
            "assignments": assignments,
            "blast_radius_compliant": single_tenant_share_pct <= max_blast_radius_pct,
        }


class WeightedFairQueueAndBreakerEngine:
    """Evaluates Weighted Fair Queuing (WFQ) starvation protection and noisy-neighbor quarantine."""

    def evaluate_fair_dispatch(
        self,
        tenant_queues: list[dict[str, Any]],
        worker_capacity_jobs: int,
        max_single_tenant_share_pct: float = 55.0,
    ) -> dict[str, Any]:
        if not tenant_queues or worker_capacity_jobs <= 0:
            raise ValueError("Non-empty tenant_queues and positive worker_capacity_jobs required")

        dispatched: dict[str, int] = {}
        quarantined: list[str] = []
        weights_total = 0.0
        parsed: list[tuple[str, int, float, bool]] = []

        for q in tenant_queues:
            tid = str(q.get("tenant_id", "")).strip()
            pending = int(q.get("pending_jobs", -1))
            weight = float(q.get("tier_weight", -1.0))
            burst_abuser = bool(q.get("exceeded_burst_cap", False))
            if not tid or pending < 0 or weight <= 0:
                raise ValueError("Invalid tenant queue record")
            if burst_abuser:
                quarantined.append(tid)
                dispatched[tid] = 0
            else:
                parsed.append((tid, pending, weight, burst_abuser))
                weights_total += weight

        remaining = worker_capacity_jobs
        if weights_total > 0:
            for tid, pending, weight, _ in parsed:
                quota = max(1, int((weight / weights_total) * worker_capacity_jobs)) if pending > 0 else 0
                take = min(pending, quota, remaining)
                dispatched[tid] = take
                remaining -= take

            while remaining > 0:
                progressed = False
                for tid, pending, _, _ in parsed:
                    if remaining <= 0:
                        break
                    if dispatched[tid] < pending:
                        dispatched[tid] += 1
                        remaining -= 1
                        progressed = True
                if not progressed:
                    break

        total_dispatched = sum(dispatched.values())
        max_share_pct = round(
            max((cnt / total_dispatched) * 100.0 for cnt in dispatched.values()), 2
        ) if total_dispatched > 0 else 0.0
        starved = [
            tid for tid, pending, _, _ in parsed if pending > 0 and dispatched.get(tid, 0) == 0
        ]
        return {
            "total_dispatched": total_dispatched,
            "dispatched_per_tenant": dispatched,
            "quarantined_abusers": quarantined,
            "starved_healthy_tenants": starved,
            "max_single_tenant_share_pct": max_share_pct,
            "fair_queuing_healthy": len(starved) == 0 and (
                len(parsed) <= 1 or max_share_pct <= max_single_tenant_share_pct
            ),
        }


class TenantCogsAndMarginLedger:
    """Allocates shared SaaS infra COGS per tenant in exact integer micro-cents (zero imbalance)."""

    def reconcile_tenant_cogs(
        self,
        total_cogs_usd: float,
        tenant_usage: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_cogs_usd <= 0 or not tenant_usage:
            raise ValueError("Positive total_cogs_usd and non-empty tenant_usage required")

        total_micro_cents = int(round(total_cogs_usd * 1_000_000))
        total_weight = sum(float(t.get("weighted_units", 0.0)) for t in tenant_usage)
        if total_weight <= 0:
            raise ValueError("Total weighted_units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, t in enumerate(tenant_usage):
            tid = str(t.get("tenant_id", "")).strip()
            units = float(t.get("weighted_units", -1.0))
            if not tid or units < 0:
                raise ValueError("Each tenant requires non-empty tenant_id and weighted_units >= 0")
            if idx < len(tenant_usage) - 1:
                share = int((units / total_weight) * total_micro_cents)
                allocations[tid] = allocations.get(tid, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[tid] = allocations.get(tid, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "tenant_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
