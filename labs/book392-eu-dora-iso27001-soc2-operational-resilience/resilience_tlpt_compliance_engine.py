#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 392 Companion Lab (Lab #149): EU DORA, ISO 27001 & SOC2 Resilience Engines
Evaluates DORA incident reporting SLAs, RTO/RPO failover resilience, and cross-framework evidence mapping.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


class UnsafeResilienceError(ValueError):
    """Raised when DORA reporting SLAs, RTO/RPO thresholds, or evidence integrity constraints fail."""


@dataclass(frozen=True)
class ResilienceSample:
    drill_id: str
    rto_minutes: float
    rpo_minutes: float
    data_loss_records: int


class DoraIncidentSlaEvaluator:
    """Evaluates DORA Art. 19 incident classification and regulator reporting timelines."""

    MAX_TRIAGE_MIN = 120.0
    MAX_INITIAL_NOTIFY_MIN = 240.0
    MAX_INTERMEDIATE_HOURS = 72.0

    def evaluate_timeline(
        self,
        triage_minutes: float,
        initial_notify_minutes: float,
        intermediate_report_hours: float,
        strict: bool = True,
    ) -> Dict[str, object]:
        if min(triage_minutes, initial_notify_minutes, intermediate_report_hours) < 0:
            raise UnsafeResilienceError("Incident timeline durations cannot be negative")

        triage_ok = triage_minutes <= self.MAX_TRIAGE_MIN
        notify_ok = initial_notify_minutes <= self.MAX_INITIAL_NOTIFY_MIN
        intermediate_ok = intermediate_report_hours <= self.MAX_INTERMEDIATE_HOURS
        compliant = triage_ok and notify_ok and intermediate_ok

        if strict and not compliant:
            raise UnsafeResilienceError(
                f"DORA incident timeline breach: triage={triage_minutes}m, notify={initial_notify_minutes}m, inter={intermediate_report_hours}h"
            )

        return {
            "dora_compliant": compliant,
            "triage_ok": triage_ok,
            "initial_notify_ok": notify_ok,
            "intermediate_ok": intermediate_ok,
            "headroom_notify_minutes": round(self.MAX_INITIAL_NOTIFY_MIN - initial_notify_minutes, 2),
        }


class RtoRpoFailoverSimulator:
    """Simulates multi-region failover drills against Tier-0 RTO <= 15m and RPO <= 5m bounds."""

    def simulate(
        self,
        samples: List[ResilienceSample],
        max_rto_minutes: float = 15.0,
        max_rpo_minutes: float = 5.0,
        strict: bool = True,
    ) -> Dict[str, float]:
        if not samples:
            raise UnsafeResilienceError("At least one failover drill sample is required")
        if max_rto_minutes <= 0 or max_rpo_minutes < 0:
            raise UnsafeResilienceError("Invalid RTO/RPO ceiling")

        worst_rto = max(s.rto_minutes for s in samples)
        worst_rpo = max(s.rpo_minutes for s in samples)
        avg_rto = round(sum(s.rto_minutes for s in samples) / len(samples), 2)
        total_lost = sum(max(0, s.data_loss_records) for s in samples)
        passed_drills = sum(
            1 for s in samples
            if s.rto_minutes <= max_rto_minutes and s.rpo_minutes <= max_rpo_minutes and s.data_loss_records == 0
        )
        pass_rate_pct = round((passed_drills / len(samples)) * 100.0, 2)

        if strict and (worst_rto > max_rto_minutes or worst_rpo > max_rpo_minutes or total_lost > 0):
            raise UnsafeResilienceError(
                f"Failover SLA breach: worst_rto={worst_rto}m, worst_rpo={worst_rpo}m, lost={total_lost}"
            )

        return {
            "drill_count": float(len(samples)),
            "avg_rto_minutes": avg_rto,
            "worst_rto_minutes": round(worst_rto, 2),
            "worst_rpo_minutes": round(worst_rpo, 2),
            "total_lost_records": float(total_lost),
            "pass_rate_pct": pass_rate_pct,
        }


class CrossFrameworkEvidenceMapper:
    """Maps continuous engineering evidence artifacts across EU DORA, ISO 27001:2022 & SOC 2 Type II."""

    def score_readiness(
        self,
        dora_controls_verified_pct: float,
        iso27001_controls_verified_pct: float,
        soc2_controls_verified_pct: float,
    ) -> Dict[str, object]:
        for v in (dora_controls_verified_pct, iso27001_controls_verified_pct, soc2_controls_verified_pct):
            if not (0.0 <= v <= 100.0):
                raise UnsafeResilienceError("Control verification percentages must be within 0..100")

        composite = round(
            dora_controls_verified_pct * 0.40
            + iso27001_controls_verified_pct * 0.30
            + soc2_controls_verified_pct * 0.30,
            2,
        )
        return {
            "dora_pct": dora_controls_verified_pct,
            "iso27001_pct": iso27001_controls_verified_pct,
            "soc2_pct": soc2_controls_verified_pct,
            "resilience_readiness_score_pct": composite,
            "audit_ready": composite >= 95.0 and min(dora_controls_verified_pct, iso27001_controls_verified_pct, soc2_controls_verified_pct) >= 92.0,
        }
