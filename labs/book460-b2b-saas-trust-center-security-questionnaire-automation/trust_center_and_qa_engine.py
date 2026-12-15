#!/usr/bin/env python3
"""NDA vault watermarking engine, grounded RAG questionnaire auditor & enterprise ARR micro-cent ledger."""
from __future__ import annotations

import hashlib
from typing import Any


class NdaVaultAccessAndWatermarkEngine:
    """Validates buyer NDA clickwrap, CRM tenant ACL scope, and forensic PDF watermark tokens."""

    def evaluate_access_requests(self, requests: list[dict[str, Any]]) -> dict[str, Any]:
        if not requests:
            raise ValueError("Non-empty NDA access requests list required")

        granted = 0
        denied = 0
        violations: list[str] = []
        watermarks: list[str] = []

        for req in requests:
            rid = str(req.get("request_id", "")).strip()
            buyer_email = str(req.get("buyer_email", "")).strip()
            nda_signed = bool(req.get("nda_signed", False))
            tenant_acl_ok = bool(req.get("tenant_acl_ok", False))
            approval_min = float(req.get("approval_minutes", 999.0))
            if not rid or "@" not in buyer_email or approval_min < 0:
                raise ValueError("Valid request_id, buyer_email, and non-negative approval_minutes required")

            if not nda_signed or not tenant_acl_ok or approval_min > 15.0:
                denied += 1
                if not nda_signed:
                    violations.append(f"{rid}:MISSING_NDA_CLICKWRAP")
                if not tenant_acl_ok:
                    violations.append(f"{rid}:CROSS_TENANT_ACL_BLOCKED")
                if approval_min > 15.0:
                    violations.append(f"{rid}:APPROVAL_LATENCY_GT_15M")
                continue

            wm = hashlib.sha256(f"{rid}|{buyer_email}".encode("utf-8")).hexdigest()[:16]
            watermarks.append(wm)
            granted += 1

        return {
            "requests_evaluated": len(requests),
            "granted_count": granted,
            "denied_count": denied,
            "watermarks_issued": watermarks,
            "violation_count": len(violations),
            "violations": violations,
            "vault_compliant": len(violations) == 0,
        }


class GroundedQuestionnaireRagEngine:
    """Enforces canonical evidence citations, >=0.90 confidence & mandatory human sign-off on Q&A."""

    def evaluate_questionnaire_items(self, items: list[dict[str, Any]]) -> dict[str, Any]:
        if not items:
            raise ValueError("Non-empty questionnaire items list required")

        approved_items = 0
        routed_to_sme = 0
        violations: list[str] = []

        for it in items:
            qid = str(it.get("question_id", "")).strip()
            citations = list(it.get("citation_ids", []))
            confidence = float(it.get("confidence", 0.0))
            human_approved = bool(it.get("human_approved", False))
            has_unverified_claim = bool(it.get("contains_unverified_claim", False))
            if not qid or not (0.0 <= confidence <= 1.0):
                raise ValueError("Each item requires question_id and confidence in [0, 1]")

            if has_unverified_claim:
                violations.append(f"{qid}:UNVERIFIED_CLAIM_BLOCKED")
            if not citations:
                violations.append(f"{qid}:MISSING_CANONICAL_CITATION")
            if confidence < 0.90:
                routed_to_sme += 1
                violations.append(f"{qid}:LOW_CONFIDENCE_FAIL_CLOSED")
            if not human_approved:
                violations.append(f"{qid}:MISSING_HUMAN_SIGNOFF")
            if not has_unverified_claim and citations and confidence >= 0.90 and human_approved:
                approved_items += 1

        citation_cov = round(
            (sum(1 for it in items if it.get("citation_ids")) / len(items)) * 100.0, 2
        )
        return {
            "items_evaluated": len(items),
            "approved_items": approved_items,
            "routed_to_sme_count": routed_to_sme,
            "citation_coverage_pct": citation_cov,
            "violation_count": len(violations),
            "violations": violations,
            "questionnaire_ready": len(violations) == 0,
        }


class EnterpriseDealSecurityMicroCentLedger:
    """Allocates enterprise security-review costs and accelerated ARR in exact integer micro-cents."""

    def reconcile_deal_review_attribution(
        self,
        total_review_cost_usd: float,
        deal_shares: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_review_cost_usd <= 0 or not deal_shares:
            raise ValueError("Positive total_review_cost_usd and non-empty deal_shares required")

        total_micro_cents = int(round(total_review_cost_usd * 1_000_000))
        total_units = sum(float(d.get("weighted_qa_items", 0.0)) for d in deal_shares)
        if total_units <= 0:
            raise ValueError("Total weighted_qa_items must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, dl in enumerate(deal_shares):
            deal = str(dl.get("deal_id", "")).strip()
            units = float(dl.get("weighted_qa_items", -1.0))
            if not deal or units < 0:
                raise ValueError("Each deal share requires deal_id and weighted_qa_items >= 0")
            if idx < len(deal_shares) - 1:
                share = int((units / total_units) * total_micro_cents)
                allocations[deal] = allocations.get(deal, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[deal] = allocations.get(deal, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "deal_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
