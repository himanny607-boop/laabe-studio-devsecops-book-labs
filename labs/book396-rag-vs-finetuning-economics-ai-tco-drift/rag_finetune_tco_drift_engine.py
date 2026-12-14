#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 396 Companion Lab (Lab #151): RAG vs Fine-Tuning TCO, Context Budget & Embedding Drift Engine
Pure Python 3.11+ deterministic AI FinOps & retrieval drift calculators. Zero third-party dependencies.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, List


class UnsafeAiEconomicsError(ValueError):
    """Raised when context budgets, drift ceilings, or AI TCO guardrails are breached."""


@dataclass(frozen=True)
class WorkloadEconomicsProfile:
    monthly_queries: int
    corpus_change_freq_days: float
    avg_rag_context_tokens: int
    prefix_cache_hit_pct: float
    requires_live_citations: bool


class RagVsFineTuneTcoCalculator:
    """Computes monthly TCO for RAG vs LoRA Fine-Tuning vs Hybrid architectures."""

    def compare_tco(
        self,
        profile: WorkloadEconomicsProfile,
        rag_vector_db_monthly_usd: float,
        lora_gpu_hourly_usd: float = 2.40,
        ft_training_amortized_monthly_usd: float = 420.0,
    ) -> Dict[str, Any]:
        if profile.monthly_queries <= 0:
            raise UnsafeAiEconomicsError("monthly_queries must be > 0")
        # Effective RAG input tokens after prefix caching (cached tokens billed at 25%)
        cache_frac = max(0.0, min(1.0, profile.prefix_cache_hit_pct / 100.0))
        effective_input_tokens = profile.avg_rag_context_tokens * ((1.0 - cache_frac) + cache_frac * 0.25)
        # Assume $1.20 / 1M effective input tokens + $4.00 / 1M output tokens (~250 output tokens/query)
        rag_llm_cost = (profile.monthly_queries / 1_000_000.0) * (
            effective_input_tokens * 1.20 + 250.0 * 4.00
        )
        rag_total_usd = rag_llm_cost + rag_vector_db_monthly_usd

        # LoRA Fine-Tuning reduces prompt context to ~350 tokens + requires GPU hosting + periodic retrain
        retrain_multiplier = max(1.0, 30.0 / max(1.0, profile.corpus_change_freq_days))
        ft_gpu_monthly = lora_gpu_hourly_usd * 730.0
        ft_total_usd = ft_gpu_monthly + (ft_training_amortized_monthly_usd * min(retrain_multiplier, 8.0))

        if profile.requires_live_citations or profile.corpus_change_freq_days <= 7.0:
            recommended = "RAG_PREFIX_CACHED"
        elif ft_total_usd < rag_total_usd * 0.85:
            recommended = "LORA_FINE_TUNE"
        else:
            recommended = "HYBRID_RAG_LORA"

        rag_unit_per_1k = (rag_total_usd / profile.monthly_queries) * 1000.0
        ft_unit_per_1k = (ft_total_usd / profile.monthly_queries) * 1000.0
        return {
            "rag_monthly_usd": round(rag_total_usd, 2),
            "lora_ft_monthly_usd": round(ft_total_usd, 2),
            "rag_cost_per_1k_queries_usd": round(rag_unit_per_1k, 4),
            "ft_cost_per_1k_queries_usd": round(ft_unit_per_1k, 4),
            "recommended_architecture": recommended,
        }


class ContextWindowBudgetOptimizer:
    """Optimizes top-k chunk count and prompt fill percentage to prevent lost-in-the-middle decay."""

    def optimize(
        self,
        max_model_context_tokens: int,
        system_and_query_tokens: int,
        candidate_chunks: int,
        tokens_per_chunk: int,
        rerank_top_k: int,
        strict: bool = True,
    ) -> Dict[str, Any]:
        if max_model_context_tokens <= 0 or rerank_top_k <= 0 or tokens_per_chunk <= 0:
            raise UnsafeAiEconomicsError("Context limits and chunk dimensions must be > 0")
        used_tokens = system_and_query_tokens + (rerank_top_k * tokens_per_chunk)
        utilization_pct = (used_tokens / max_model_context_tokens) * 100.0
        naive_tokens = system_and_query_tokens + (candidate_chunks * tokens_per_chunk)
        token_reduction_pct = ((naive_tokens - used_tokens) / max(1, naive_tokens)) * 100.0
        if strict and utilization_pct > 65.0:
            raise UnsafeAiEconomicsError(
                f"Context window utilization {utilization_pct:.1f}% exceeds 65% anti-bloat cap"
            )
        return {
            "used_tokens": used_tokens,
            "utilization_pct": round(utilization_pct, 2),
            "token_reduction_pct": round(max(0.0, token_reduction_pct), 2),
            "lost_in_middle_risk": "LOW" if utilization_pct <= 55.0 else "ELEVATED",
        }


class EmbeddingDriftMonitorEngine:
    """Computes Population Stability Index (PSI) and cosine drift across embedding distributions."""

    def evaluate_drift(
        self,
        baseline_dist: List[float],
        current_dist: List[float],
        recall_at_k_pct: float,
        prefix_cache_hit_pct: float,
    ) -> Dict[str, Any]:
        if not baseline_dist or len(baseline_dist) != len(current_dist):
            raise UnsafeAiEconomicsError("Baseline and current distributions must match and be non-empty")
        eps = 1e-6
        psi = 0.0
        for b, c in zip(baseline_dist, current_dist):
            b_clamped = max(eps, b)
            c_clamped = max(eps, c)
            psi += (c_clamped - b_clamped) * math.log(c_clamped / b_clamped)

        drift_detected = psi > 0.15 or recall_at_k_pct < 88.0
        # Economics efficiency blends recall quality, cache reuse, and stability
        score = min(
            100.0,
            max(0.0, round(recall_at_k_pct * 0.55 + prefix_cache_hit_pct * 0.35 + max(0.0, (0.20 - psi) * 50.0), 2)),
        )
        return {
            "psi": round(psi, 4),
            "recall_at_k_pct": round(recall_at_k_pct, 2),
            "reembed_required": drift_detected,
            "economics_efficiency_score_pct": score,
        }
