#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 364 Companion Lab (Lab #135) — DSAR Orchestrator, Consent/GPC & Crypto-Erasure Engine
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class DsarTicket:
    ticket_id: str
    jurisdiction: str  # EU, UK, US-CA, CH
    request_type: str  # access, delete, correct, opt_out_sale
    elapsed_days: int
    identity_verified: bool
    systems_acked: int
    systems_total: int


class DsarSlaAndOrchestrator:
    """Computes statutory DSAR SLA deadlines and connector fan-out completion."""

    SLA_DAYS = {"EU": 30, "UK": 30, "CH": 30, "US-CA": 45}

    def evaluate_ticket(self, ticket: DsarTicket) -> Dict[str, object]:
        if ticket.jurisdiction not in self.SLA_DAYS:
            raise ValueError(f"Unsupported jurisdiction: {ticket.jurisdiction}")
        if ticket.elapsed_days < 0 or ticket.systems_total <= 0 or ticket.systems_acked < 0:
            raise ValueError("Invalid ticket counters")

        sla = self.SLA_DAYS[ticket.jurisdiction]
        remaining = sla - ticket.elapsed_days
        completion_pct = round((min(ticket.systems_acked, ticket.systems_total) / ticket.systems_total) * 100.0, 2)
        ready_to_close = ticket.identity_verified and ticket.systems_acked >= ticket.systems_total
        breach = remaining < 0 and not ready_to_close
        imminent = 0 <= remaining <= 5 and not ready_to_close

        return {
            "ticket_id": ticket.ticket_id,
            "statutory_sla_days": sla,
            "days_remaining": remaining,
            "completion_pct": completion_pct,
            "ready_to_close": ready_to_close,
            "sla_breached": breach,
            "sla_imminent_warning": imminent,
        }


class ConsentAndGpcEvaluator:
    """Deterministically evaluates processing permissions against GPC, TCF consent, age & SPI limits."""

    def evaluate_purpose(
        self,
        jurisdiction: str,
        purpose: str,  # necessary, analytics, ads_sharing, ai_training
        gpc_header: bool,
        consent_granted: List[str],
        age_years: int = 25,
        limit_sensitive_pi: bool = False,
        is_sensitive_pi: bool = False,
    ) -> Dict[str, object]:
        if purpose not in {"necessary", "analytics", "ads_sharing", "ai_training"}:
            raise ValueError(f"Unknown purpose: {purpose}")
        if age_years < 0:
            raise ValueError("age_years must be non-negative")

        if purpose == "necessary":
            return {"allowed": True, "reason": "strictly_necessary_contract_or_security"}

        if is_sensitive_pi and limit_sensitive_pi:
            return {"allowed": False, "reason": "blocked_by_cpra_limit_sensitive_pi"}

        if age_years < 16 and purpose in {"analytics", "ads_sharing", "ai_training"} and purpose not in consent_granted:
            return {"allowed": False, "reason": "blocked_minor_requires_explicit_opt_in"}

        if gpc_header and purpose in {"ads_sharing", "ai_training"}:
            return {"allowed": False, "reason": "blocked_by_sec_gpc_signal"}

        if jurisdiction in {"EU", "UK", "CH"}:
            allowed = purpose in consent_granted
            return {"allowed": allowed, "reason": "gdpr_opt_in_present" if allowed else "blocked_missing_gdpr_opt_in"}

        # US-CA opt-out model unless sensitive or minor
        if purpose == "ads_sharing" and "opt_out_ads_sharing" in consent_granted:
            return {"allowed": False, "reason": "blocked_by_user_opt_out"}
        if purpose == "ai_training" and "opt_out_ai_training" in consent_granted:
            return {"allowed": False, "reason": "blocked_by_ai_opt_out"}
        return {"allowed": True, "reason": "cpra_permitted_no_opt_out"}


class CryptoErasureAndRetentionPlanner:
    """Models per-subject DEK key-shredding coverage and residual PII exposure."""

    def assess_erasure_readiness(
        self,
        total_datastores: int,
        dek_encrypted_stores: int,
        backup_ttl_days: int,
        restore_re_suppression_active: bool,
        ropa_mapped_stores: int,
    ) -> Dict[str, object]:
        if total_datastores <= 0 or backup_ttl_days < 0:
            raise ValueError("Invalid datastore or backup TTL parameters")
        dek_cov = round((min(dek_encrypted_stores, total_datastores) / total_datastores) * 100.0, 2)
        ropa_cov = round((min(ropa_mapped_stores, total_datastores) / total_datastores) * 100.0, 2)
        zombie_risk = (backup_ttl_days > 35) or (not restore_re_suppression_active)
        readiness = round((dek_cov * 0.55) + (ropa_cov * 0.30) + (15.0 if not zombie_risk else 0.0), 2)
        return {
            "dek_coverage_pct": dek_cov,
            "ropa_coverage_pct": ropa_cov,
            "zombie_pii_risk": zombie_risk,
            "erasure_readiness_score": readiness,
        }
