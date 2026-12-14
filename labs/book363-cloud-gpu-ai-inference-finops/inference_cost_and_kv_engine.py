#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 363 Companion Lab (Lab #134) — Inference Cost, KV-Cache & GPU Arbitrage Engine
Models VRAM/KV-cache capacity, tiered multi-LLM routing ROI, and Spot/Reserved fleet TCO.
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class ModelServingConfig:
    params_billions: float
    num_layers: int
    num_kv_heads: int
    head_dim: int
    weights_precision: str  # fp16, fp8, int4_awq, int4_gptq
    kv_precision: str  # fp16, fp8, int8
    gpu_vram_gb: float = 80.0
    gpu_hourly_usd: float = 2.85
    avg_seq_len: int = 4096
    paged_attention_eff: float = 0.94


PRECISION_BYTES: Dict[str, float] = {
    "fp32": 4.0,
    "fp16": 2.0,
    "bf16": 2.0,
    "fp8": 1.0,
    "int8": 1.0,
    "int4_awq": 0.55,
    "int4_gptq": 0.55,
}


class GpuMemoryAndBatchPlanner:
    """Calculates weights VRAM, GQA KV-cache per sequence, max concurrency, and $/1M tokens."""

    def estimate_capacity(self, cfg: ModelServingConfig) -> Dict[str, float]:
        if cfg.params_billions <= 0 or cfg.gpu_vram_gb <= 0:
            raise ValueError("Model parameters and GPU VRAM must be positive")
        w_bytes = PRECISION_BYTES.get(cfg.weights_precision)
        kv_bytes = PRECISION_BYTES.get(cfg.kv_precision)
        if w_bytes is None or kv_bytes is None:
            raise ValueError("Unsupported precision mode")

        weights_gb = (cfg.params_billions * 1e9 * w_bytes) / (1024 ** 3)
        activation_overhead_gb = max(2.0, cfg.gpu_vram_gb * 0.08)
        kv_pool_gb = max(0.0, cfg.gpu_vram_gb - weights_gb - activation_overhead_gb)

        # 2 (K and V) * layers * kv_heads * head_dim * bytes_per_elem * seq_len
        kv_per_token_bytes = 2 * cfg.num_layers * cfg.num_kv_heads * cfg.head_dim * kv_bytes
        kv_per_seq_gb = (kv_per_token_bytes * cfg.avg_seq_len) / (1024 ** 3)
        effective_kv_gb = kv_pool_gb * cfg.paged_attention_eff
        max_concurrent_seqs = int(effective_kv_gb / kv_per_seq_gb) if kv_per_seq_gb > 0 else 0

        # Throughput scales sublinearly with concurrency, capped by HBM bandwidth
        base_tok_sec = 42.0 if w_bytes <= 1.0 else 28.0
        total_tok_sec = round(base_tok_sec * max(1, min(max_concurrent_seqs, 64)) * 0.72, 2) if max_concurrent_seqs > 0 else 0.0
        tokens_per_hour = total_tok_sec * 3600.0
        cost_per_1m_tokens = round((cfg.gpu_hourly_usd / tokens_per_hour) * 1_000_000.0, 4) if tokens_per_hour > 0 else float("inf")

        return {
            "weights_gb": round(weights_gb, 3),
            "kv_pool_gb": round(kv_pool_gb, 3),
            "kv_per_seq_mb": round(kv_per_seq_gb * 1024.0, 3),
            "max_concurrent_seqs": float(max_concurrent_seqs),
            "estimated_tok_per_sec": total_tok_sec,
            "cost_per_1m_tokens_usd": cost_per_1m_tokens,
            "fits_single_gpu": weights_gb + activation_overhead_gb < cfg.gpu_vram_gb,
        }


class TieredInferenceCostRouter:
    """Computes blended token FinOps savings across semantic cache, prefix cache, and 3 model tiers."""

    def evaluate_routing(
        self,
        monthly_requests: int,
        avg_input_tokens: int,
        avg_output_tokens: int,
        semantic_cache_hit_rate: float = 0.18,
        prefix_cache_hit_rate: float = 0.55,
        tier_weights: Dict[str, float] | None = None,
    ) -> Dict[str, float]:
        if monthly_requests <= 0 or avg_input_tokens <= 0 or avg_output_tokens <= 0:
            raise ValueError("Request and token counts must be positive")
        if not (0.0 <= semantic_cache_hit_rate <= 0.95):
            raise ValueError("Invalid semantic cache hit rate")
        if not (0.0 <= prefix_cache_hit_rate <= 0.95):
            raise ValueError("Invalid prefix cache hit rate")

        weights = tier_weights or {"small_8b_fp8": 0.62, "medium_32b_awq": 0.26, "frontier_70b": 0.12}
        if abs(sum(weights.values()) - 1.0) > 1e-6:
            raise ValueError("Tier weights must sum to 1.0")

        # Price per 1M tokens (input / output)
        tier_prices = {
            "small_8b_fp8": (0.08, 0.18),
            "medium_32b_awq": (0.28, 0.65),
            "frontier_70b": (1.80, 5.40),
        }

        baseline_in_m = (monthly_requests * avg_input_tokens) / 1_000_000.0
        baseline_out_m = (monthly_requests * avg_output_tokens) / 1_000_000.0
        baseline_cost = baseline_in_m * 1.80 + baseline_out_m * 5.40

        active_ratio = 1.0 - semantic_cache_hit_rate
        effective_in_m = baseline_in_m * active_ratio * (1.0 - prefix_cache_hit_rate * 0.75)
        effective_out_m = baseline_out_m * active_ratio

        routed_cost = 0.0
        for tier, share in weights.items():
            in_p, out_p = tier_prices[tier]
            routed_cost += share * (effective_in_m * in_p + effective_out_m * out_p)

        # Semantic cache infrastructure overhead ($0.002 per 1k cached hits)
        cache_infra_cost = (monthly_requests * semantic_cache_hit_rate / 1000.0) * 0.002
        total_routed = routed_cost + cache_infra_cost
        savings_pct = ((baseline_cost - total_routed) / baseline_cost) * 100.0 if baseline_cost > 0 else 0.0

        return {
            "baseline_monthly_usd": round(baseline_cost, 2),
            "routed_monthly_usd": round(total_routed, 2),
            "monthly_savings_usd": round(baseline_cost - total_routed, 2),
            "cost_reduction_pct": round(savings_pct, 2),
        }


class SpotFleetArbitrageCalculator:
    """Calculates blended GPU cluster TCO across On-Demand, Reserved, and Spot instances."""

    def compute_fleet_tco(
        self,
        total_gpus: int,
        ondemand_hourly_usd: float = 3.20,
        reserved_ratio: float = 0.35,
        spot_ratio: float = 0.50,
        reserved_discount: float = 0.38,
        spot_discount: float = 0.68,
        spot_reclaim_overhead_pct: float = 0.04,
    ) -> Dict[str, float]:
        if total_gpus <= 0:
            raise ValueError("total_gpus must be positive")
        if reserved_ratio < 0 or spot_ratio < 0 or (reserved_ratio + spot_ratio) > 1.0 + 1e-9:
            raise ValueError("Invalid fleet pool ratios")

        ondemand_ratio = max(0.0, 1.0 - reserved_ratio - spot_ratio)
        hours = 730.0
        baseline_monthly = total_gpus * ondemand_hourly_usd * hours

        od_cost = total_gpus * ondemand_ratio * ondemand_hourly_usd * hours
        res_cost = total_gpus * reserved_ratio * ondemand_hourly_usd * (1.0 - reserved_discount) * hours
        spot_cost = total_gpus * spot_ratio * ondemand_hourly_usd * (1.0 - spot_discount) * (1.0 + spot_reclaim_overhead_pct) * hours

        blended_monthly = od_cost + res_cost + spot_cost
        savings_pct = ((baseline_monthly - blended_monthly) / baseline_monthly) * 100.0

        return {
            "baseline_ondemand_usd": round(baseline_monthly, 2),
            "blended_fleet_usd": round(blended_monthly, 2),
            "monthly_savings_usd": round(baseline_monthly - blended_monthly, 2),
            "fleet_savings_pct": round(savings_pct, 2),
            "ondemand_ratio": round(ondemand_ratio, 4),
        }
