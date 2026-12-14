#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 359 Companion Lab (Lab #132) — Production RAG & VectorDB Policy Auditor
18 deterministic RAG-as-Code rules (RAGP001-RAGP018) with OASIS SARIF 2.1.0 export.
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import copy
from typing import Any, Dict, List

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "RAGP001": {"title": "Hybrid BM25 + dense vector retrieval with RRF fusion enabled", "severity": "error", "domain": "retrieval"},
    "RAGP002": {"title": "Pre-query tenant namespace & ACL metadata filter enforced", "severity": "error", "domain": "isolation"},
    "RAGP003": {"title": "Semantic chunk size 256-1024 tokens with 10-20% overlap", "severity": "warning", "domain": "ingestion"},
    "RAGP004": {"title": "Parent-document / sentence-window context expansion active", "severity": "warning", "domain": "retrieval"},
    "RAGP005": {"title": "Citation span grounding & faithfulness score >= 0.88 required", "severity": "error", "domain": "grounding"},
    "RAGP006": {"title": "Abstain / 'insufficient evidence' fallback enabled below threshold", "severity": "error", "domain": "grounding"},
    "RAGP007": {"title": "HNSW recall@10 >= 0.95 verified against brute-force baseline", "severity": "error", "domain": "vectordb"},
    "RAGP008": {"title": "End-to-end retrieval + rerank p95 latency <= 220 ms", "severity": "error", "domain": "latency"},
    "RAGP009": {"title": "Scalar int8 or binary quantization + Matryoshka truncation enabled", "severity": "warning", "domain": "finops"},
    "RAGP010": {"title": "Two-stage cross-encoder reranking capped <= top-40 candidates", "severity": "warning", "domain": "latency"},
    "RAGP011": {"title": "Indirect prompt-injection delimiter & instruction-hierarchy guard", "severity": "error", "domain": "security"},
    "RAGP012": {"title": "Pre-embedding PII, Luhn PAN & API-key scrubber enforced", "severity": "error", "domain": "security"},
    "RAGP013": {"title": "Semantic query cache hit ratio >= 0.35 with tenant-scoped keys", "severity": "warning", "domain": "finops"},
    "RAGP014": {"title": "Context token budget per generation request <= 16,000 tokens", "severity": "error", "domain": "finops"},
    "RAGP015": {"title": "Incremental CDC tombstones & stale-chunk TTL <= 24 hours", "severity": "error", "domain": "ingestion"},
    "RAGP016": {"title": "Vector index replication factor >= 2 & point-in-time snapshots", "severity": "error", "domain": "resilience"},
    "RAGP017": {"title": "Golden eval set regression gate blocks recall or faithfulness drop > 2%", "severity": "error", "domain": "governance"},
    "RAGP018": {"title": "Embedding model version pinned in index metadata & migration dual-write", "severity": "warning", "domain": "ingestion"},
}


def build_hardened_rag_policy() -> Dict[str, Any]:
    """Return a clean baseline policy passing all 18 RAGP rules with score 100."""
    return {
        "retrieval": {
            "hybrid_bm25_dense_enabled": True,
            "rrf_k": 60,
            "parent_doc_expansion_enabled": True,
            "reranker_enabled": True,
            "reranker_top_k_candidates": 25,
            "p95_retrieval_latency_ms": 145,
        },
        "ingestion": {
            "chunk_tokens": 512,
            "chunk_overlap_pct": 15.0,
            "cdc_tombstone_sync_hours": 4,
            "embedding_model_pinned": True,
            "dual_write_migration_enabled": True,
        },
        "vectordb": {
            "hnsw_recall_at_10": 0.97,
            "quantization_mode": "int8",
            "matryoshka_dim": 512,
            "replication_factor": 3,
            "pitr_snapshot_enabled": True,
            "semantic_cache_hit_ratio": 0.48,
            "cache_tenant_scoped": True,
        },
        "grounding_and_budget": {
            "citation_verification_enabled": True,
            "min_faithfulness_score": 0.91,
            "abstain_on_low_evidence": True,
            "max_context_tokens_per_query": 10000,
            "golden_eval_drop_pct": 0.6,
            "ci_eval_gate_enabled": True,
        },
        "security": {
            "pre_query_acl_filter_enforced": True,
            "prompt_injection_delimiter_guard": True,
            "pre_embed_pii_secret_scrubber": True,
        },
    }


def _evaluate_rules(policy: Dict[str, Any]) -> List[Dict[str, str]]:
    r = policy.get("retrieval", {})
    ing = policy.get("ingestion", {})
    v = policy.get("vectordb", {})
    g = policy.get("grounding_and_budget", {})
    s = policy.get("security", {})
    findings: List[Dict[str, str]] = []

    def fail(rid: str, msg: str) -> None:
        meta = RULE_CATALOG[rid]
        findings.append({"rule_id": rid, "severity": meta["severity"], "domain": meta["domain"], "title": meta["title"], "message": msg})

    if not r.get("hybrid_bm25_dense_enabled") or int(r.get("rrf_k", 0)) <= 0:
        fail("RAGP001", "Hybrid BM25+dense retrieval with positive RRF k required")
    if not s.get("pre_query_acl_filter_enforced"):
        fail("RAGP002", "Pre-query tenant/ACL metadata filter must run before ANN search")
    ct = int(ing.get("chunk_tokens", 0))
    ov = float(ing.get("chunk_overlap_pct", 0.0))
    if not (256 <= ct <= 1024 and 10.0 <= ov <= 20.0):
        fail("RAGP003", "Chunk size must be 256-1024 tokens with 10-20% overlap")
    if not r.get("parent_doc_expansion_enabled"):
        fail("RAGP004", "Parent-document / sentence-window context expansion disabled")
    if not g.get("citation_verification_enabled") or float(g.get("min_faithfulness_score", 0.0)) < 0.88:
        fail("RAGP005", "Citation verification enabled & faithfulness >= 0.88 required")
    if not g.get("abstain_on_low_evidence"):
        fail("RAGP006", "Abstain fallback on insufficient retrieved evidence must be enabled")
    if float(v.get("hnsw_recall_at_10", 0.0)) < 0.95:
        fail("RAGP007", "HNSW recall@10 fell below 0.95 production floor")
    if int(r.get("p95_retrieval_latency_ms", 9999)) > 220:
        fail("RAGP008", "Retrieval + rerank p95 latency exceeds 220 ms SLA")
    if v.get("quantization_mode") not in {"int8", "binary", "pq"} or int(v.get("matryoshka_dim", 9999)) > 1024:
        fail("RAGP009", "Vector quantization (int8/binary/pq) & Matryoshka dim <= 1024 required")
    if not r.get("reranker_enabled") or int(r.get("reranker_top_k_candidates", 999)) > 40:
        fail("RAGP010", "Cross-encoder reranker enabled with <= 40 candidates required")
    if not s.get("prompt_injection_delimiter_guard"):
        fail("RAGP011", "Indirect prompt-injection delimiter & hierarchy guard disabled")
    if not s.get("pre_embed_pii_secret_scrubber"):
        fail("RAGP012", "Pre-embedding PII/PAN/secret scrubber must be enabled")
    if float(v.get("semantic_cache_hit_ratio", 0.0)) < 0.35 or not v.get("cache_tenant_scoped"):
        fail("RAGP013", "Tenant-scoped semantic cache hit ratio >= 0.35 required")
    if int(g.get("max_context_tokens_per_query", 999999)) > 16000:
        fail("RAGP014", "Context token budget per generation request exceeds 16,000")
    if int(ing.get("cdc_tombstone_sync_hours", 999)) > 24:
        fail("RAGP015", "CDC tombstone sync SLA exceeds 24 hours")
    if int(v.get("replication_factor", 0)) < 2 or not v.get("pitr_snapshot_enabled"):
        fail("RAGP016", "VectorDB replication >= 2 and PITR snapshots required")
    if not g.get("ci_eval_gate_enabled") or float(g.get("golden_eval_drop_pct", 99.0)) > 2.0:
        fail("RAGP017", "CI golden-eval gate must block recall/faithfulness drop > 2.0%")
    if not ing.get("embedding_model_pinned") or not ing.get("dual_write_migration_enabled"):
        fail("RAGP018", "Embedding model version pinning & dual-write migration required")
    return findings


def export_sarif_2_1_0(findings: List[Dict[str, str]]) -> Dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "laabe-production-rag-auditor",
                "version": "2027.1.0",
                "rules": [{"id": k, "shortDescription": {"text": v["title"]}} for k, v in RULE_CATALOG.items()],
            }},
            "results": [{
                "ruleId": f["rule_id"],
                "level": f["severity"],
                "message": {"text": f["message"]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "rag_pipeline_policy.json"}}}],
            } for f in findings],
        }],
    }


def audit_rag_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    pol = copy.deepcopy(policy)
    findings = _evaluate_rules(pol)
    error_count = sum(1 for f in findings if f["severity"] == "error")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")
    score = max(0, 100 - error_count * 7 - warning_count * 3)
    return {
        "passed": len(findings) == 0,
        "rag_score": score,
        "total_rules": len(RULE_CATALOG),
        "finding_count": len(findings),
        "error_count": error_count,
        "warning_count": warning_count,
        "findings": findings,
        "sarif": export_sarif_2_1_0(findings),
    }
