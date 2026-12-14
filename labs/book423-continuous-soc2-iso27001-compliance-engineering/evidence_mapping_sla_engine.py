#!/usr/bin/env python3
"""SOC2/ISO-27001 control evidence mapper, offboarding SLA evaluator & audit readiness scorer."""
from __future__ import annotations

import hashlib
from typing import Any


class ControlEvidenceMapper:
    """Maps automated telemetry evidence across SOC 2 TSC and ISO/IEC 27001:2022 Annex A controls."""

    def evaluate_evidence(
        self,
        artifacts: list[dict[str, Any]],
        max_freshness_hours: float = 24.0,
    ) -> dict[str, Any]:
        if not artifacts or max_freshness_hours <= 0:
            raise ValueError("Non-empty artifacts and positive max_freshness_hours required")

        seen_ids: set[str] = set()
        duplicate_dropped = 0
        fresh_count = 0
        stale_controls: list[str] = []
        soc2_controls: set[str] = set()
        iso_controls: set[str] = set()
        evidence_hashes: dict[str, str] = {}

        for art in artifacts:
            aid = str(art.get("artifact_id", "")).strip()
            soc2 = str(art.get("soc2_control", "")).strip()
            iso = str(art.get("iso27001_control", "")).strip()
            age_h = float(art.get("age_hours", -1.0))
            payload_str = str(art.get("digest_seed", "")).strip()
            if not aid or not soc2 or not iso or age_h < 0 or not payload_str:
                raise ValueError("Artifact requires artifact_id, soc2_control, iso27001_control, age_hours>=0, digest_seed")
            if aid in seen_ids:
                duplicate_dropped += 1
                continue
            seen_ids.add(aid)
            soc2_controls.add(soc2)
            iso_controls.add(iso)
            evidence_hashes[aid] = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
            if age_h <= max_freshness_hours:
                fresh_count += 1
            else:
                stale_controls.append(soc2)

        unique_count = len(seen_ids)
        freshness_pct = round((fresh_count / unique_count) * 100.0, 2)
        return {
            "unique_artifacts": unique_count,
            "duplicate_artifacts_dropped": duplicate_dropped,
            "fresh_artifacts": fresh_count,
            "stale_controls": stale_controls,
            "freshness_pct": freshness_pct,
            "soc2_controls_covered": len(soc2_controls),
            "iso27001_controls_covered": len(iso_controls),
            "evidence_sha256_map": evidence_hashes,
            "evidence_sla_met": len(stale_controls) == 0,
        }


class AccessReviewAndOffboardingEvaluator:
    """Evaluates identity offboarding <=4h SLA and <=90-day privileged access recertification."""

    def evaluate_identities(
        self,
        offboarding_events: list[dict[str, Any]],
        access_grants: list[dict[str, Any]],
        max_offboard_hours: float = 4.0,
        max_review_age_days: int = 90,
    ) -> dict[str, Any]:
        if max_offboard_hours <= 0 or max_review_age_days <= 0:
            raise ValueError("SLA bounds must be positive")
        if not offboarding_events and not access_grants:
            raise ValueError("At least one offboarding event or access grant is required")

        late_offboards: list[str] = []
        for ev in offboarding_events:
            uid = str(ev.get("user_id", "")).strip()
            rev_h = float(ev.get("revocation_hours", -1.0))
            if not uid or rev_h < 0:
                raise ValueError("Offboarding event requires user_id and non-negative revocation_hours")
            if rev_h > max_offboard_hours:
                late_offboards.append(uid)

        overdue_reviews: list[str] = []
        for g in access_grants:
            gid = str(g.get("grant_id", "")).strip()
            age_d = int(g.get("days_since_recert", -1))
            if not gid or age_d < 0:
                raise ValueError("Access grant requires grant_id and non-negative days_since_recert")
            if age_d > max_review_age_days:
                overdue_reviews.append(gid)

        return {
            "offboarding_checked": len(offboarding_events),
            "late_offboarding_users": late_offboards,
            "access_grants_checked": len(access_grants),
            "overdue_access_grants": overdue_reviews,
            "identity_sla_compliant": len(late_offboards) == 0 and len(overdue_reviews) == 0,
        }


class ContinuousAuditReadinessCalculator:
    """Computes weighted SOC2 Type II + ISO 27001:2022 continuous readiness score."""

    def calculate_readiness(
        self,
        automated_controls: int,
        manual_controls: int,
        passing_controls: int,
        open_critical_exceptions: int = 0,
    ) -> dict[str, Any]:
        total = automated_controls + manual_controls
        if total <= 0 or automated_controls < 0 or manual_controls < 0 or passing_controls < 0 or passing_controls > total:
            raise ValueError("Invalid control counts for readiness evaluation")
        if open_critical_exceptions < 0:
            raise ValueError("open_critical_exceptions cannot be negative")

        automation_pct = round((automated_controls / total) * 100.0, 2)
        control_pass_pct = round((passing_controls / total) * 100.0, 2)
        penalty = open_critical_exceptions * 15.0
        readiness_score = round(max(0.0, (control_pass_pct * 0.70 + automation_pct * 0.30) - penalty), 2)
        return {
            "total_controls": total,
            "automation_ratio_pct": automation_pct,
            "control_pass_pct": control_pass_pct,
            "open_critical_exceptions": open_critical_exceptions,
            "readiness_score": readiness_score,
            "audit_ready": readiness_score >= 88.0 and open_critical_exceptions == 0,
        }
