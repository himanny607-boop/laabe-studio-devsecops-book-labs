#!/usr/bin/env python3
"""
Book 340 (340th Milestone) Companion Lab (Lab #123) -- Cross-Framework Control Mapper, DSAR Erasure & Breach SLA Engine
Zero-dependency Python 3.11+ engine mapping SOC2 Type II / GDPR / HIPAA / ISO27001 controls,
orchestrating GDPR Art.17 cascade DSAR erasure, and computing statutory breach notification deadlines.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set, Tuple


@dataclass(frozen=True)
class UnifiedControlMapping:
    control_id: str
    domain: str
    soc2_tsc: Tuple[str, ...]
    gdpr_articles: Tuple[str, ...]
    hipaa_cfr: Tuple[str, ...]
    iso27001_annex_a: Tuple[str, ...]
    evidence_cadence_days: int


UNIFIED_CONTROL_MATRIX: Dict[str, UnifiedControlMapping] = {
    "UC-IAM-01": UnifiedControlMapping("UC-IAM-01", "Identity & MFA", ("CC6.1", "CC6.2"), ("Art.32",), ("164.312(a)(1)", "164.312(d)"), ("A.5.15", "A.8.5"), 30),
    "UC-IAM-02": UnifiedControlMapping("UC-IAM-02", "Access Reviews & Offboarding", ("CC6.2", "CC6.3"), ("Art.5(1)(f)", "Art.32"), ("164.308(a)(3)", "164.308(a)(4)"), ("A.5.18",), 90),
    "UC-CHG-01": UnifiedControlMapping("UC-CHG-01", "Change Management & CI Gates", ("CC8.1",), ("Art.25", "Art.32"), ("164.308(a)(8)",), ("A.8.32",), 30),
    "UC-VUL-01": UnifiedControlMapping("UC-VUL-01", "Vulnerability Remediation SLAs", ("CC7.1",), ("Art.32",), ("164.308(a)(1)(ii)(A)",), ("A.8.8",), 30),
    "UC-LOG-01": UnifiedControlMapping("UC-LOG-01", "SIEM & Immutable Audit Logs", ("CC7.2", "CC7.3"), ("Art.5(2)", "Art.32"), ("164.312(b)", "164.316(b)(2)"), ("A.8.15",), 30),
    "UC-BCP-01": UnifiedControlMapping("UC-BCP-01", "Encrypted Backups & Restore Drills", ("A1.2",), ("Art.32(1)(c)",), ("164.308(a)(7)(ii)(A)",), ("A.8.13",), 90),
    "UC-PRI-01": UnifiedControlMapping("UC-PRI-01", "RoPA, Consent & Retention", ("P1.1", "P4.2"), ("Art.5", "Art.6", "Art.7", "Art.30"), ("164.530(j)",), ("A.5.34",), 180),
    "UC-PRI-02": UnifiedControlMapping("UC-PRI-02", "DSAR Right-to-Erasure Cascade", ("P4.3",), ("Art.17",), ("164.524",), ("A.5.34",), 30),
    "UC-VND-01": UnifiedControlMapping("UC-VND-01", "Vendor DPA & HIPAA BAA Governance", ("CC9.2",), ("Art.28", "Art.44"), ("164.308(b)(1)", "164.314(a)"), ("A.5.19",), 180),
    "UC-CRY-01": UnifiedControlMapping("UC-CRY-01", "AES-256 KMS & TLS 1.3 Encryption", ("CC6.1", "CC6.7"), ("Art.32(1)(a)",), ("164.312(a)(2)(iv)", "164.312(e)(2)(ii)"), ("A.8.24",), 90),
    "UC-INC-01": UnifiedControlMapping("UC-INC-01", "Breach Notification & IR Drills", ("CC7.3", "CC7.4"), ("Art.33", "Art.34"), ("164.404", "164.408"), ("A.5.24",), 180),
    "UC-EVD-01": UnifiedControlMapping("UC-EVD-01", "HMAC-SHA256 Evidence Chain", ("CC7.2", "CC4.1"), ("Art.5(2)",), ("164.312(c)(1)",), ("A.5.36",), 30),
}


class CrossFrameworkControlMapper:
    """Single-evidence-many-frameworks control mapper reducing audit duplication."""

    def __init__(self, matrix: Optional[Dict[str, UnifiedControlMapping]] = None) -> None:
        self.matrix = matrix or UNIFIED_CONTROL_MATRIX

    def controls_for_framework(self, framework: str) -> List[UnifiedControlMapping]:
        fw = framework.strip().lower()
        out: List[UnifiedControlMapping] = []
        for ctrl in self.matrix.values():
            if fw == "soc2" and ctrl.soc2_tsc:
                out.append(ctrl)
            elif fw == "gdpr" and ctrl.gdpr_articles:
                out.append(ctrl)
            elif fw == "hipaa" and ctrl.hipaa_cfr:
                out.append(ctrl)
            elif fw == "iso27001" and ctrl.iso27001_annex_a:
                out.append(ctrl)
        return sorted(out, key=lambda c: c.control_id)

    def deduplication_ratio(self) -> float:
        total_refs = sum(
            len(c.soc2_tsc) + len(c.gdpr_articles) + len(c.hipaa_cfr) + len(c.iso27001_annex_a)
            for c in self.matrix.values()
        )
        return round(total_refs / max(1, len(self.matrix)), 2)


@dataclass
class DsarErasureTicket:
    ticket_id: str
    subject_hash: str
    requested_at_iso: str
    deadline_iso: str
    required_stores: Tuple[str, ...]
    erased_stores: Set[str]
    legal_hold: bool = False
    status: str = "OPEN"


class DsarErasureOrchestrator:
    """Deterministic GDPR Art. 17 cascade deletion orchestrator with 30-day statutory tracking."""

    def __init__(self, required_stores: Tuple[str, ...] = ("postgres_primary", "analytics_warehouse", "backup_tombstone", "search_index")) -> None:
        if not required_stores:
            raise ValueError("required_stores must be non-empty")
        self.required_stores = tuple(required_stores)
        self._tickets: Dict[str, DsarErasureTicket] = {}

    @staticmethod
    def hash_subject_id(raw_subject_id: str, salt: str) -> str:
        return hashlib.sha256(f"{salt}:{raw_subject_id}".encode("utf-8")).hexdigest()

    def open_request(self, ticket_id: str, subject_hash: str, requested_at: datetime, legal_hold: bool = False) -> DsarErasureTicket:
        if len(subject_hash) != 64:
            raise ValueError("subject_hash must be a 64-char SHA-256 hex digest (no raw PII)")
        if requested_at.tzinfo is None:
            requested_at = requested_at.replace(tzinfo=timezone.utc)
        deadline = requested_at + timedelta(days=30)
        status = "EXEMPT_LEGAL_HOLD" if legal_hold else "OPEN"
        t = DsarErasureTicket(
            ticket_id=ticket_id,
            subject_hash=subject_hash,
            requested_at_iso=requested_at.isoformat(),
            deadline_iso=deadline.isoformat(),
            required_stores=self.required_stores,
            erased_stores=set(),
            legal_hold=legal_hold,
            status=status,
        )
        self._tickets[ticket_id] = t
        return t

    def record_store_erasure(self, ticket_id: str, store_name: str, completed_at: datetime) -> DsarErasureTicket:
        t = self._tickets[ticket_id]
        if t.legal_hold:
            return t
        if store_name not in t.required_stores:
            raise ValueError(f"Unknown store {store_name}")
        t.erased_stores.add(store_name)
        if completed_at.tzinfo is None:
            completed_at = completed_at.replace(tzinfo=timezone.utc)
        deadline = datetime.fromisoformat(t.deadline_iso)
        if t.erased_stores == set(t.required_stores):
            t.status = "COMPLETED_ON_TIME" if completed_at <= deadline else "COMPLETED_LATE"
        return t

    def evaluate_sla(self, ticket_id: str, now: datetime) -> Tuple[bool, int]:
        t = self._tickets[ticket_id]
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        deadline = datetime.fromisoformat(t.deadline_iso)
        days_left = (deadline - now).days
        if t.status in ("COMPLETED_ON_TIME", "EXEMPT_LEGAL_HOLD"):
            return True, days_left
        if t.status == "COMPLETED_LATE":
            return False, days_left
        return now <= deadline, days_left


@dataclass(frozen=True)
class BreachDeadlinePlan:
    gdpr_supervisory_deadline_iso: str
    hipaa_individual_deadline_iso: str
    hipaa_hhs_immediate_required: bool
    gdpr_within_72h: bool


class BreachNotificationTimer:
    """Statutory deadline calculator for GDPR Art. 33 (72 hours) and HIPAA (60 days / >= 500 affected)."""

    @staticmethod
    def evaluate(discovered_at: datetime, notified_at: Optional[datetime], affected_individuals: int) -> BreachDeadlinePlan:
        if affected_individuals < 0:
            raise ValueError("affected_individuals must be non-negative")
        if discovered_at.tzinfo is None:
            discovered_at = discovered_at.replace(tzinfo=timezone.utc)
        gdpr_dl = discovered_at + timedelta(hours=72)
        hipaa_dl = discovered_at + timedelta(days=60)
        within_72h = True
        if notified_at is not None:
            if notified_at.tzinfo is None:
                notified_at = notified_at.replace(tzinfo=timezone.utc)
            within_72h = notified_at <= gdpr_dl
        return BreachDeadlinePlan(
            gdpr_supervisory_deadline_iso=gdpr_dl.isoformat(),
            hipaa_individual_deadline_iso=hipaa_dl.isoformat(),
            hipaa_hhs_immediate_required=(affected_individuals >= 500),
            gdpr_within_72h=within_72h,
        )
