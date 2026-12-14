#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 359 Companion Lab (Lab #132) — VectorDB Index Sizing, Hybrid RRF Fusion & Quantization TCO Engine
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import dataclasses
from typing import Any, Dict, List


@dataclasses.dataclass(frozen=True)
class IndexConfig:
    vector_count: int
    dimensions: int
    precision: str  # "fp32", "fp16", "int8", "binary"
    hnsw_m: int = 16
    ef_search: int = 64


BYTES_PER_DIM = {"fp32": 4.0, "fp16": 2.0, "int8": 1.0, "binary": 0.125}


class VectorIndexSizingCalculator:
    """Estimate RAM footprint, recall@10, p95 latency, and monthly cluster TCO."""

    def estimate_footprint(self, cfg: IndexConfig) -> Dict[str, Any]:
        if cfg.vector_count <= 0 or cfg.dimensions <= 0:
            raise ValueError("vector_count and dimensions must be positive")
        bpd = BYTES_PER_DIM.get(cfg.precision)
        if bpd is None:
            raise ValueError(f"Unsupported precision: {cfg.precision}")
        raw_bytes = cfg.vector_count * cfg.dimensions * bpd
        # HNSW graph links overhead: ~8 bytes * M links per node + 25% allocator headroom
        graph_bytes = cfg.vector_count * cfg.hnsw_m * 8
        total_gb = ((raw_bytes + graph_bytes) * 1.25) / (1024 ** 3)
        recall_est = min(0.995, 0.84 + (cfg.hnsw_m * 0.003) + (cfg.ef_search * 0.0011) - (0.045 if cfg.precision == "binary" else 0.006 if cfg.precision == "int8" else 0.0))
        p95_ms = round(12.0 + (cfg.ef_search * 0.42) + (cfg.dimensions / 256.0) * 4.5 + (0.0 if cfg.precision != "fp32" else 11.0), 2)
        monthly_ram_usd = round(max(45.0, total_gb * 14.5), 2)
        return {
            "precision": cfg.precision,
            "total_ram_gb": round(total_gb, 3),
            "estimated_recall_at_10": round(recall_est, 4),
            "estimated_p95_ms": p95_ms,
            "monthly_ram_usd": monthly_ram_usd,
        }

    def compare_quantization_savings(self, vector_count: int, full_dim: int, matryoshka_dim: int, precision: str) -> Dict[str, Any]:
        base = self.estimate_footprint(IndexConfig(vector_count, full_dim, "fp32", 16, 64))
        opt = self.estimate_footprint(IndexConfig(vector_count, matryoshka_dim, precision, 16, 64))
        ram_reduction_pct = round((1.0 - (opt["total_ram_gb"] / max(0.0001, base["total_ram_gb"]))) * 100.0, 2)
        cost_savings_pct = round((1.0 - (opt["monthly_ram_usd"] / max(0.01, base["monthly_ram_usd"]))) * 100.0, 2)
        return {"baseline_gb": base["total_ram_gb"], "optimized_gb": opt["total_ram_gb"], "ram_reduction_pct": ram_reduction_pct, "cost_savings_pct": cost_savings_pct}


class HybridRRFFusionEngine:
    """Reciprocal Rank Fusion (RRF) combining sparse BM25 and dense cosine rankings."""

    def fuse(self, bm25_ids: List[str], dense_ids: List[str], k: int = 60, top_n: int = 10) -> List[Dict[str, Any]]:
        if k <= 0:
            raise ValueError("RRF k must be positive")
        scores: Dict[str, float] = {}
        for rank, doc_id in enumerate(bm25_ids, start=1):
            scores[doc_id] = scores.get(doc_id, 0.0) + 1.0 / (k + rank)
        for rank, doc_id in enumerate(dense_ids, start=1):
            scores[doc_id] = scores.get(doc_id, 0.0) + 1.0 / (k + rank)
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:top_n]
        return [{"doc_id": d, "rrf_score": round(s, 6)} for d, s in ranked]


class FaithfulnessAndHallucinationScorer:
    """Evaluate claim-to-citation grounding ratio and decide ALLOW vs ABSTAIN."""

    def score_response(self, total_claims: int, supported_claims: int, contradiction_claims: int, min_faithfulness: float = 0.88) -> Dict[str, Any]:
        if total_claims <= 0:
            return {"faithfulness": 0.0, "hallucination_rate": 1.0, "decision": "ABSTAIN"}
        supported = max(0, min(total_claims, supported_claims))
        contradictions = max(0, min(total_claims, contradiction_claims))
        faithfulness = max(0.0, (supported - contradictions * 0.5) / total_claims)
        hallucination_rate = round(1.0 - (supported / total_claims), 4)
        decision = "ANSWER_WITH_CITATIONS" if faithfulness >= min_faithfulness and contradictions == 0 else "ABSTAIN"
        return {"faithfulness": round(faithfulness, 4), "hallucination_rate": hallucination_rate, "decision": decision}
