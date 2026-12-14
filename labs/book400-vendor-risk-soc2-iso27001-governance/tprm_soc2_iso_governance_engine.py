#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 400 🏆 400th Milestone Companion Lab (Lab #153): TPRM Risk Scorer, SOC2/ISO Mapper & Exit SLA Simulator
Pure Python 3.11+ deterministic vendor governance calculators. Zero third-party dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


class UnsafeVendorGovernanceError(ValueError):
    """Raised when vendor residual risk, concentration caps, or SOC2/ISO control parity fail."""


@dataclass(frozen=True)
class VendorRiskProfile:
    vendor_id: str
    tier: str
    inherent_score: float
    control_effectiveness_pct: float
    dependency_share_pct: float


class VendorPortfolioRiskScorer:
    """Computes residual vendor risk, concentration ceilings, and strict Tier-0 safety checks."""

    def analyze(
        self,
        vendors: List[VendorRiskProfile],
        max_concentration_pct: float = 30.0,
        max_residual_score: float = 25.0,
        strict: bool = True,
    ) -> Dict[str, Any]:
        if not vendors:
            raise UnsafeVendorGovernanceError("Vendor list must be non-empty")
        residuals: Dict[str, float] = {}
        max_conc = 0.0
        for v in vendors:
            residual = round(v.inherent_score * (1.0 - v.control_effectiveness_pct / 100.0), 2)
            residuals[v.vendor_id] = residual
            max_conc = max(max_conc, v.dependency_share_pct)
        worst_residual = max(residuals.values())
        if strict and (max_conc > max_concentration_pct or worst_residual > max_residual_score):
            raise UnsafeVendorGovernanceError(
                f"Vendor portfolio breach: max_conc={max_conc:.1f}% worst_residual={worst_residual:.2f}"
            )
        return {
            "vendor_count": len(vendors),
            "residual_scores": residuals,
            "worst_residual_score": worst_residual,
            "max_concentration_pct": round(max_conc, 2),
        }


class Soc2IsoControlMapper:
    """Maps TPRM controls across SOC 2 CC6/CC7/CC9 and ISO/IEC 27001:2022 Annex A.5.19-A.5.23."""

    REQUIRED_MAPPINGS = {
        "SOC2_CC6.1_ACCESS": "ISO27001_A5.18",
        "SOC2_CC6.7_CRYPTO": "ISO27001_A8.24",
        "SOC2_CC7.2_MONITOR": "ISO27001_A5.21",
        "SOC2_CC9.2_VENDOR": "ISO27001_A5.19",
    }

    def evaluate(self, implemented_soc2_controls: set[str], evidence_age_hours: float, strict: bool = True) -> Dict[str, Any]:
        matched = [c for c in self.REQUIRED_MAPPINGS if c in implemented_soc2_controls]
        coverage_pct = round((len(matched) / len(self.REQUIRED_MAPPINGS)) * 100.0, 2)
        if strict and (coverage_pct < 100.0 or evidence_age_hours > 24.0):
            raise UnsafeVendorGovernanceError(
                f"SOC2/ISO control gap: coverage={coverage_pct:.1f}% evidence_age={evidence_age_hours:.1f}h"
            )
        return {
            "matched_controls": len(matched),
            "coverage_pct": coverage_pct,
            "iso_controls_covered": [self.REQUIRED_MAPPINGS[c] for c in matched],
            "audit_ready": coverage_pct == 100.0 and evidence_age_hours <= 24.0,
        }


class SubprocessorExitAndSlaSimulator:
    """Simulates Tier-0 vendor exit drills, breach SLA enforcement, and governance readiness score."""

    def simulate(
        self,
        vendor_breach_slas_hours: List[float],
        exit_tested_flags: List[bool],
        overdue_reviews: int,
    ) -> Dict[str, Any]:
        total = len(vendor_breach_slas_hours)
        if total == 0 or len(exit_tested_flags) != total:
            return {
                "vendor_count": 0,
                "sla_compliant": 0,
                "exit_tested": 0,
                "governance_readiness_score_pct": 0.0,
            }
        sla_ok = sum(1 for h in vendor_breach_slas_hours if h <= 24.0)
        exit_ok = sum(1 for ok in exit_tested_flags if ok)
        base_pct = (((sla_ok + exit_ok) / (2 * total)) * 100.0)
        penalty = max(0.0, overdue_reviews * 8.0)
        score = max(0.0, min(100.0, round(base_pct - penalty, 2)))
        return {
            "vendor_count": total,
            "sla_compliant": sla_ok,
            "exit_tested": exit_ok,
            "overdue_reviews": overdue_reviews,
            "governance_readiness_score_pct": score,
        }
