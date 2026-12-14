#!/usr/bin/env python3
"""DSAR crypto-erasure orchestrator, EU AI-Act FRIA evaluator & privacy readiness calculator."""
from __future__ import annotations

from typing import Any


class DsarAndCryptoErasureEngine:
    """Evaluates GDPR/CCPA DSAR SLA compliance, DEK crypto-erasure, and vendor propagation."""

    def evaluate_dsar_requests(
        self,
        requests: list[dict[str, Any]],
        max_sla_days: int = 30,
    ) -> dict[str, Any]:
        if not requests or max_sla_days <= 0:
            raise ValueError("Non-empty requests and positive max_sla_days required")

        overdue_ids: list[str] = []
        erased_count = 0
        propagated_count = 0
        frameworks: set[str] = set()

        for req in requests:
            rid = str(req.get("request_id", "")).strip()
            fw = str(req.get("framework", "")).strip().lower()
            elapsed = int(req.get("elapsed_days", -1))
            erased = bool(req.get("crypto_erased", False))
            prop = bool(req.get("subprocessors_notified", False))
            if not rid or fw not in ("gdpr", "ccpa", "cpra") or elapsed < 0:
                raise ValueError("Invalid DSAR request record")
            frameworks.add(fw)
            if elapsed > max_sla_days:
                overdue_ids.append(rid)
            if erased:
                erased_count += 1
            if prop:
                propagated_count += 1

        total = len(requests)
        erasure_pct = round((erased_count / total) * 100.0, 2)
        prop_pct = round((propagated_count / total) * 100.0, 2)
        return {
            "requests_evaluated": total,
            "frameworks_covered": sorted(frameworks),
            "overdue_request_ids": overdue_ids,
            "crypto_erasure_pct": erasure_pct,
            "subprocessor_propagation_pct": prop_pct,
            "dsar_sla_met": len(overdue_ids) == 0 and erasure_pct == 100.0 and prop_pct == 100.0,
        }


class EuAiActAndPiiLineageEvaluator:
    """Evaluates EU AI Act Annex III FRIA coverage, kill switches, opt-outs, and PII leaks."""

    def evaluate_ai_systems(self, systems: list[dict[str, Any]]) -> dict[str, Any]:
        if not systems:
            raise ValueError("Non-empty systems list required")

        total_pii_leaks = 0
        noncompliant_systems: list[str] = []
        high_risk_count = 0

        for sys_rec in systems:
            sid = str(sys_rec.get("system_id", "")).strip()
            tier = str(sys_rec.get("annex_iii_tier", "")).strip().lower()
            fria_ok = bool(sys_rec.get("fria_completed", False))
            kill_ok = bool(sys_rec.get("human_kill_switch", False))
            leaks = int(sys_rec.get("pii_leak_count", -1))
            opt_ok = bool(sys_rec.get("training_opt_out_honored", False))
            if not sid or tier not in ("high_risk", "limited_risk", "minimal_risk") or leaks < 0:
                raise ValueError("Invalid AI system governance record")
            total_pii_leaks += leaks
            if tier == "high_risk":
                high_risk_count += 1
                if not (fria_ok and kill_ok):
                    noncompliant_systems.append(sid)
            if leaks > 0 or not opt_ok:
                if sid not in noncompliant_systems:
                    noncompliant_systems.append(sid)

        return {
            "systems_audited": len(systems),
            "high_risk_systems": high_risk_count,
            "total_pii_leaks": total_pii_leaks,
            "noncompliant_systems": noncompliant_systems,
            "ai_act_compliant": len(noncompliant_systems) == 0 and total_pii_leaks == 0,
        }


class ConsentAndRopaCoverageCalculator:
    """Computes weighted consent parity, GPC honor rate, and Art. 30 RoPA readiness."""

    def compute_readiness(self, domains: list[dict[str, Any]]) -> dict[str, Any]:
        if not domains:
            raise ValueError("Non-empty domains list required")

        scores: list[float] = []
        for d in domains:
            name = str(d.get("domain", "")).strip()
            consent_pct = float(d.get("consent_parity_pct", -1.0))
            gpc_pct = float(d.get("gpc_honored_pct", -1.0))
            ropa_pct = float(d.get("ropa_coverage_pct", -1.0))
            if not name or not (0.0 <= consent_pct <= 100.0) or not (0.0 <= gpc_pct <= 100.0) or not (0.0 <= ropa_pct <= 100.0):
                raise ValueError("Invalid domain privacy telemetry")
            weighted = 0.35 * consent_pct + 0.35 * gpc_pct + 0.30 * ropa_pct
            scores.append(weighted)

        readiness = round(sum(scores) / len(scores), 2)
        return {
            "domains_evaluated": len(domains),
            "readiness_score": readiness,
            "privacy_ready": readiness >= 90.0,
        }
