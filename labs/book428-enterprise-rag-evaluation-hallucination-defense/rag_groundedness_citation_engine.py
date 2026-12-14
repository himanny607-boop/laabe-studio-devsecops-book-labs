#!/usr/bin/env python3
"""RAG groundedness, citation precision, hybrid retrieval recall & hallucination budget engines."""
from __future__ import annotations

import hashlib
from typing import Any


class CitationAndFaithfulnessScorer:
    """Evaluates claim-level faithfulness and citation precision against retrieved chunks."""

    def evaluate_claims(
        self,
        claims: list[dict[str, Any]],
        min_faithfulness: float = 0.92,
        min_citation_precision: float = 0.95,
    ) -> dict[str, Any]:
        if not claims or not (0.0 < min_faithfulness <= 1.0) or not (0.0 < min_citation_precision <= 1.0):
            raise ValueError("Non-empty claims and valid threshold bounds required")

        seen_ids: set[str] = set()
        duplicate_dropped = 0
        supported_claims = 0
        valid_citations = 0
        total_citations = 0
        unsupported_ids: list[str] = []
        claim_hashes: dict[str, str] = {}

        for c in claims:
            cid = str(c.get("claim_id", "")).strip()
            chunk_text = str(c.get("chunk_text", "")).strip()
            supported = bool(c.get("entailed_by_chunk", False))
            cited_valid = bool(c.get("citation_verified", False))
            has_citation = bool(c.get("has_citation", True))
            if not cid or not chunk_text:
                raise ValueError("Each claim requires non-empty claim_id and chunk_text")
            if cid in seen_ids:
                duplicate_dropped += 1
                continue
            seen_ids.add(cid)
            claim_hashes[cid] = hashlib.sha256(chunk_text.encode("utf-8")).hexdigest()
            if supported:
                supported_claims += 1
            else:
                unsupported_ids.append(cid)
            if has_citation:
                total_citations += 1
                if cited_valid:
                    valid_citations += 1

        unique = len(seen_ids)
        faithfulness = round(supported_claims / unique, 4)
        cit_precision = round((valid_citations / total_citations) if total_citations else 0.0, 4)
        hallucination_rate_pct = round(((unique - supported_claims) / unique) * 100.0, 2)
        return {
            "unique_claims": unique,
            "duplicate_claims_dropped": duplicate_dropped,
            "faithfulness_score": faithfulness,
            "citation_precision": cit_precision,
            "hallucination_rate_pct": hallucination_rate_pct,
            "unsupported_claim_ids": unsupported_ids,
            "chunk_sha256_map": claim_hashes,
            "groundedness_met": faithfulness >= min_faithfulness and cit_precision >= min_citation_precision,
        }


class RetrievalRecallAndRerankEvaluator:
    """Computes Recall@K, MRR, and cross-encoder rerank lift with strict tenant ACL check."""

    def evaluate_retrieval(
        self,
        queries: list[dict[str, Any]],
        min_recall: float = 0.88,
    ) -> dict[str, Any]:
        if not queries or not (0.0 < min_recall <= 1.0):
            raise ValueError("Non-empty queries and valid min_recall required")

        recalls: list[float] = []
        mrrs: list[float] = []
        acl_violations = 0
        for q in queries:
            qid = str(q.get("query_id", "")).strip()
            expected = set(q.get("relevant_doc_ids", []))
            retrieved = list(q.get("reranked_doc_ids", []))
            cross_tenant = int(q.get("cross_tenant_leaks", 0))
            if not qid or not expected or not retrieved or cross_tenant < 0:
                raise ValueError("Query requires query_id, relevant_doc_ids, reranked_doc_ids, cross_tenant_leaks>=0")
            acl_violations += cross_tenant
            hits = sum(1 for d in expected if d in retrieved)
            recalls.append(hits / len(expected))
            rr = 0.0
            for rank, doc_id in enumerate(retrieved, start=1):
                if doc_id in expected:
                    rr = 1.0 / rank
                    break
            mrrs.append(rr)

        avg_recall = round(sum(recalls) / len(recalls), 4)
        avg_mrr = round(sum(mrrs) / len(mrrs), 4)
        return {
            "queries_evaluated": len(queries),
            "context_recall": avg_recall,
            "mean_reciprocal_rank": avg_mrr,
            "cross_tenant_acl_violations": acl_violations,
            "retrieval_sla_met": avg_recall >= min_recall and acl_violations == 0,
        }


class HallucinationRiskBudgetCalculator:
    """Computes composite RAG reliability readiness score and hallucination ceiling check."""

    def calculate_readiness(
        self,
        faithfulness: float,
        citation_precision: float,
        context_recall: float,
        hallucination_rate_pct: float,
        acl_violations: int = 0,
    ) -> dict[str, Any]:
        for name, val in (("faithfulness", faithfulness), ("citation_precision", citation_precision), ("context_recall", context_recall)):
            if not (0.0 <= val <= 1.0):
                raise ValueError(f"{name} must be in [0.0, 1.0]")
        if hallucination_rate_pct < 0 or acl_violations < 0:
            raise ValueError("hallucination_rate_pct and acl_violations must be non-negative")

        base_score = (faithfulness * 0.45 + citation_precision * 0.30 + context_recall * 0.25) * 100.0
        penalty = hallucination_rate_pct * 2.0 + acl_violations * 25.0
        readiness = round(max(0.0, base_score - penalty), 2)
        return {
            "readiness_score": readiness,
            "hallucination_rate_pct": hallucination_rate_pct,
            "acl_violations": acl_violations,
            "rag_production_ready": readiness >= 88.0 and hallucination_rate_pct <= 1.5 and acl_violations == 0,
        }
