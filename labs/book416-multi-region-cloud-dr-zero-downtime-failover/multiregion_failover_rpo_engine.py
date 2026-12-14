#!/usr/bin/env python3
"""Multi-region RPO/RTO failover budget calculator, split-brain fencing & standby warmth planner."""
from __future__ import annotations

from typing import Any


class RpoRtoFailoverBudgetCalculator:
    """Computes effective RPO and RTO across health detection, fencing, DNS TTL, and drain."""

    def evaluate(
        self,
        replication_lag_s: float,
        health_detection_s: float,
        db_promotion_s: float,
        dns_ttl_s: float,
        rpo_sla_s: float = 5.0,
        rto_sla_s: float = 60.0,
    ) -> dict[str, Any]:
        if min(replication_lag_s, health_detection_s, db_promotion_s, dns_ttl_s) < 0 or rpo_sla_s <= 0 or rto_sla_s <= 0:
            raise ValueError("Non-negative latencies and positive SLAs required")

        effective_rpo_s = round(replication_lag_s, 2)
        effective_rto_s = round(health_detection_s + db_promotion_s + dns_ttl_s, 2)
        return {
            "effective_rpo_s": effective_rpo_s,
            "effective_rto_s": effective_rto_s,
            "rpo_within_sla": effective_rpo_s <= rpo_sla_s,
            "rto_within_sla": effective_rto_s <= rto_sla_s,
            "within_sla": effective_rpo_s <= rpo_sla_s and effective_rto_s <= rto_sla_s,
        }


class SplitBrainFencingValidator:
    """Validates strictly monotonic fencing epochs and witness quorum before regional promotion."""

    def validate_promotion(
        self,
        current_epoch: int,
        proposed_epoch: int,
        quorum_acks: int,
        total_voters: int,
    ) -> dict[str, Any]:
        if current_epoch < 0 or proposed_epoch < 0 or quorum_acks < 0 or total_voters < 1:
            raise ValueError("Invalid epoch or quorum voter counts")

        majority = (total_voters // 2) + 1
        epoch_monotonic = proposed_epoch > current_epoch
        quorum_met = quorum_acks >= majority
        safe_to_promote = epoch_monotonic and quorum_met
        return {
            "epoch_monotonic": epoch_monotonic,
            "quorum_required": majority,
            "quorum_met": quorum_met,
            "safe_to_promote": safe_to_promote,
            "rejection_reason": None if safe_to_promote else ("STALE_EPOCH" if not epoch_monotonic else "NO_QUORUM"),
        }


class StandbyCapacityWarmthPlanner:
    """Evaluates standby compute/DB warmth against peak traffic takeover without cold-start collapse."""

    def plan(
        self,
        peak_primary_rps: float,
        warm_standby_rps: float,
        autoscale_burst_seconds: float,
        target_warm_ratio: float = 0.75,
    ) -> dict[str, Any]:
        if peak_primary_rps <= 0 or warm_standby_rps < 0 or autoscale_burst_seconds < 0:
            raise ValueError("Positive peak_primary_rps and non-negative standby/burst required")

        warm_ratio = round(warm_standby_rps / peak_primary_rps, 3)
        immediate_headroom_ok = warm_ratio >= target_warm_ratio and autoscale_burst_seconds <= 60.0
        return {
            "warm_ratio": warm_ratio,
            "target_warm_ratio": target_warm_ratio,
            "deficit_rps": round(max(0.0, peak_primary_rps * target_warm_ratio - warm_standby_rps), 2),
            "ready_for_zero_downtime_cutover": immediate_headroom_ok,
        }
