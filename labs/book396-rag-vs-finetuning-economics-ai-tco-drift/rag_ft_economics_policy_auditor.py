#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 396 Companion Lab (Lab #151): RAG vs Fine-Tuning Economics, Context Windows & Drift Auditor
18 deterministic rules (RAGECON001..RAGECON018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_rag_ft_policy() -> Dict[str, Any]:
    """Return a baseline 2027 Enterprise AI TCO & Retrieval Governance policy passing all 18 rules."""
    return {
        "rag_and_context": {
            "tco_workload_routing_matrix_enabled": True,
            "prompt_prefix_cache_enabled": True,
            "context_window_utilization_cap_pct": 55.0,
            "semantic_chunk_dedup_enabled": True,
            "hybrid_bm25_vector_rerank_enabled": True,
            "pii_acl_pre_retrieval_filter": True,
        },
        "embedding_and_finetuning": {
            "embedding_model_pinned_version": True,
            "shadow_index_blue_green_reembed": True,
            "embedding_drift_psi_max": 0.10,
            "recall_at_k_regression_floor_pct": 91.0,
            "finetuning_eval_roi_gate_enabled": True,
            "lora_adapter_isolation_enabled": True,
        },
        "finops_and_grounding": {
            "gpu_utilization_floor_pct": 72.0,
            "citation_grounding_threshold_pct": 94.0,
            "unit_cost_per_1k_queries_usd_max": 1.85,
            "corpus_freshness_sla_minutes_max": 30,
            "mandatory_ai_finops_tags": True,
            "weekly_tco_drift_showback_enabled": True,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("RAGECON001", "error", "Require deterministic RAG vs Fine-Tuning vs Hybrid TCO routing matrix",
     lambda p: _get(p, "rag_and_context", "tco_workload_routing_matrix_enabled") is True,
     "Evaluate corpus volatility, monthly query volume, and latency before choosing RAG or LoRA FT."),
    ("RAGECON002", "error", "Enable prompt prefix caching across system prompts and shared context blocks",
     lambda p: _get(p, "rag_and_context", "prompt_prefix_cache_enabled") is True,
     "Pin deterministic prefix templates so cached input tokens cut LLM bill >= 50%."),
    ("RAGECON003", "error", "Cap context window utilization <= 65% to defeat lost-in-the-middle & token bloat",
     lambda p: isinstance(_get(p, "rag_and_context", "context_window_utilization_cap_pct"), (int, float)) and 10.0 <= _get(p, "rag_and_context", "context_window_utilization_cap_pct") <= 65.0,
     "Trim noisy top-k stuffing and keep effective prompt fill <= 65% of max context window."),
    ("RAGECON004", "warning", "Deduplicate overlapping semantic chunks prior to reranking and generation",
     lambda p: _get(p, "rag_and_context", "semantic_chunk_dedup_enabled") is True,
     "Eliminate near-duplicate chunks via cosine/MinHash deduplication before LLM stuffing."),
    ("RAGECON005", "error", "Enforce hybrid BM25 + dense retrieval with cross-encoder reranking",
     lambda p: _get(p, "rag_and_context", "hybrid_bm25_vector_rerank_enabled") is True,
     "Combine sparse lexical BM25 + dense embeddings + top-k reranker to minimize token waste."),
    ("RAGECON006", "error", "Pin immutable embedding model version tags in every vector index collection",
     lambda p: _get(p, "embedding_and_finetuning", "embedding_model_pinned_version") is True,
     "Never mix vectors from unpinned or silently upgraded embedding endpoints."),
    ("RAGECON007", "warning", "Mandate blue/green shadow index pipelines for zero-downtime re-embedding",
     lambda p: _get(p, "embedding_and_finetuning", "shadow_index_blue_green_reembed") is True,
     "Backfill new embedding versions into shadow collections and verify recall@k before cutover."),
    ("RAGECON008", "error", "Fail embedding drift gate when Population Stability Index (PSI) > 0.15",
     lambda p: isinstance(_get(p, "embedding_and_finetuning", "embedding_drift_psi_max"), (int, float)) and 0.0 < _get(p, "embedding_and_finetuning", "embedding_drift_psi_max") <= 0.15,
     "Alert and trigger scheduled re-embedding when query/corpus PSI exceeds 0.15."),
    ("RAGECON009", "error", "Enforce retrieval Recall@10 regression floor >= 88% on golden evaluation sets",
     lambda p: isinstance(_get(p, "embedding_and_finetuning", "recall_at_k_regression_floor_pct"), (int, float)) and 88.0 <= _get(p, "embedding_and_finetuning", "recall_at_k_regression_floor_pct") <= 100.0,
     "Block index promotions whenever Recall@10 drops below 88% on golden eval queries."),
    ("RAGECON010", "error", "Require >= 15% verified ROI or accuracy lift gate before fine-tuning GPU spend",
     lambda p: _get(p, "embedding_and_finetuning", "finetuning_eval_roi_gate_enabled") is True,
     "Prove RAG + few-shot cannot meet accuracy/latency SLA before funding LoRA fine-tuning."),
    ("RAGECON011", "error", "Use parameter-efficient LoRA/QLoRA multi-tenant adapters instead of full-weight forks",
     lambda p: _get(p, "embedding_and_finetuning", "lora_adapter_isolation_enabled") is True,
     "Multiplex tenant LoRA adapters on shared base vLLM weights to slash idle GPU TCO."),
    ("RAGECON012", "warning", "Maintain >= 65% fine-tuned inference GPU utilization or scale-to-zero",
     lambda p: isinstance(_get(p, "finops_and_grounding", "gpu_utilization_floor_pct"), (int, float)) and 65.0 <= _get(p, "finops_and_grounding", "gpu_utilization_floor_pct") <= 100.0,
     "Autoscale dedicated GPU pools or route low-QPS fine-tunes to serverless LoRA endpoints."),
    ("RAGECON013", "error", "Enforce RBAC/ABAC tenant ACL filtering prior to vector similarity scoring",
     lambda p: _get(p, "rag_and_context", "pii_acl_pre_retrieval_filter") is True,
     "Apply metadata ACL predicates inside vector DB queries to prevent cross-tenant leakage."),
    ("RAGECON014", "error", "Require >= 92% grounded citation verification on RAG answers",
     lambda p: isinstance(_get(p, "finops_and_grounding", "citation_grounding_threshold_pct"), (int, float)) and 92.0 <= _get(p, "finops_and_grounding", "citation_grounding_threshold_pct") <= 100.0,
     "Verify claims against retrieved chunk spans before returning high-stakes responses."),
    ("RAGECON015", "error", "Cap blended unit cost <= $2.50 per 1,000 enterprise AI queries",
     lambda p: isinstance(_get(p, "finops_and_grounding", "unit_cost_per_1k_queries_usd_max"), (int, float)) and 0.01 <= _get(p, "finops_and_grounding", "unit_cost_per_1k_queries_usd_max") <= 2.50,
     "Combine model tiering, prefix caching, and lean top-k chunks to stay <= $2.50/1k queries."),
    ("RAGECON016", "warning", "Enforce incremental corpus sync freshness SLA <= 60 minutes",
     lambda p: isinstance(_get(p, "finops_and_grounding", "corpus_freshness_sla_minutes_max"), int) and 1 <= _get(p, "finops_and_grounding", "corpus_freshness_sla_minutes_max") <= 60,
     "Stream document updates via CDC pipelines rather than stale nightly full re-indexes."),
    ("RAGECON017", "warning", "Mandate owner, env, cost_center, and model_tier tags on AI endpoints & indexes",
     lambda p: _get(p, "finops_and_grounding", "mandatory_ai_finops_tags") is True,
     "Tag vector clusters, embedding jobs, and LoRA endpoints for FinOps attribution."),
    ("RAGECON018", "warning", "Publish weekly RAG vs Fine-Tuning TCO and drift showback scorecards",
     lambda p: _get(p, "finops_and_grounding", "weekly_tco_drift_showback_enabled") is True,
     "Track $/1k queries, cache hit rates, and embedding PSI weekly across AI product teams."),
]


def audit_rag_ft_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate all 18 RAGECON rules deterministically and return structured findings + OASIS SARIF 2.1.0."""
    findings: List[Dict[str, str]] = []
    error_count = 0
    warning_count = 0
    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        try:
            passed = bool(predicate(policy))
        except Exception:
            passed = False
        if not passed:
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            if level == "error":
                error_count += 1
            else:
                warning_count += 1

    passed_count = len(RULE_CATALOG) - len(findings)
    score = round((passed_count / len(RULE_CATALOG)) * 100.0, 2)
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "laabe-rag-ft-economics-auditor",
                    "version": "2027.1.0",
                    "rules": [{"id": r[0], "shortDescription": {"text": r[2]}} for r in RULE_CATALOG],
                }
            },
            "results": [
                {
                    "ruleId": f["rule_id"],
                    "level": f["level"],
                    "message": {"text": f"{f['title']} — Remediation: {f['remediation']}"},
                }
                for f in findings
            ],
        }],
    }
    return {
        "passed": error_count == 0 and warning_count == 0,
        "score": score,
        "total_rules": len(RULE_CATALOG),
        "passed_rules": passed_count,
        "error_count": error_count,
        "warning_count": warning_count,
        "findings": findings,
        "sarif": sarif,
    }
