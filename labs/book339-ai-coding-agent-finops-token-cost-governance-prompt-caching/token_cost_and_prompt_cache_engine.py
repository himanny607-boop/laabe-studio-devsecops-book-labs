#!/usr/bin/env python3
"""
Book 339 Companion Lab (Lab #122) -- Multi-Tier Token Cost & Prompt-Cache ROI Simulation Engine
Zero-dependency Python 3.11+ pricing catalog, prefix stability analyzer, prompt-cache simulator,
and deterministic multi-tier model router.
"""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class ModelPricingTier:
    tier_name: str
    model_id: str
    input_per_1m_usd: float
    output_per_1m_usd: float
    cache_write_mult: float = 1.25
    cache_read_mult: float = 0.10
    max_context_tokens: int = 200000

    @property
    def cache_write_per_1m_usd(self) -> float:
        return round(self.input_per_1m_usd * self.cache_write_mult, 6)

    @property
    def cache_read_per_1m_usd(self) -> float:
        return round(self.input_per_1m_usd * self.cache_read_mult, 6)


DEFAULT_PRICING_CATALOG: Dict[str, ModelPricingTier] = {
    "mini": ModelPricingTier(
        tier_name="mini",
        model_id="coding-agent-mini-2027",
        input_per_1m_usd=0.25,
        output_per_1m_usd=1.25,
        cache_write_mult=1.25,
        cache_read_mult=0.10,
        max_context_tokens=128000,
    ),
    "standard": ModelPricingTier(
        tier_name="standard",
        model_id="coding-agent-standard-2027",
        input_per_1m_usd=3.00,
        output_per_1m_usd=15.00,
        cache_write_mult=1.25,
        cache_read_mult=0.10,
        max_context_tokens=200000,
    ),
    "frontier": ModelPricingTier(
        tier_name="frontier",
        model_id="coding-agent-frontier-2027",
        input_per_1m_usd=15.00,
        output_per_1m_usd=75.00,
        cache_write_mult=1.25,
        cache_read_mult=0.10,
        max_context_tokens=200000,
    ),
}

CACHE_BUSTER_REGEXES = [
    ("iso_timestamp", re.compile(r"\b20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")),
    ("unix_epoch_ms", re.compile(r"\b17\d{11}\b")),
    ("uuid_v4", re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)),
    ("template_dynamic_var", re.compile(r"\{\{\s*(timestamp|now|uuid|nonce|request_id)\s*\}\}", re.IGNORECASE)),
]


@dataclass(frozen=True)
class PrefixStabilityReport:
    stable: bool
    prefix_sha256: str
    estimated_tokens: int
    cache_eligible: bool
    busters_found: Tuple[str, ...]


class PromptPrefixFingerprint:
    """Deterministic prefix stability analyzer to prevent accidental prompt-cache invalidation."""

    def __init__(self, min_cacheable_tokens: int = 1024) -> None:
        if min_cacheable_tokens < 256:
            raise ValueError("min_cacheable_tokens must be >= 256")
        self.min_cacheable_tokens = min_cacheable_tokens

    @staticmethod
    def estimate_tokens(text: str) -> int:
        if not text:
            return 0
        # Conservative deterministic estimator (~3.8 chars per token for code/English)
        return max(1, int(math.ceil(len(text) / 3.8)))

    def analyze(self, prefix_text: str) -> PrefixStabilityReport:
        normalized = prefix_text.replace("\r\n", "\n")
        busters = tuple(name for name, pat in CACHE_BUSTER_REGEXES if pat.search(normalized))
        est_tokens = self.estimate_tokens(normalized)
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        return PrefixStabilityReport(
            stable=(len(busters) == 0 and len(normalized.strip()) > 0),
            prefix_sha256=digest,
            estimated_tokens=est_tokens,
            cache_eligible=(est_tokens >= self.min_cacheable_tokens and len(busters) == 0),
            busters_found=busters,
        )


@dataclass(frozen=True)
class TurnUsage:
    static_prefix_tokens: int
    dynamic_input_tokens: int
    output_tokens: int
    cache_warm: bool = True


@dataclass(frozen=True)
class CacheSimulationResult:
    tier_name: str
    turns: int
    baseline_usd: float
    cached_usd: float
    savings_usd: float
    savings_pct: float
    cache_hit_ratio: float
    break_even_turns: int


class PromptCacheSimulator:
    """Exact financial simulator comparing uncached vs prompt-cached multi-turn coding sessions."""

    def __init__(self, catalog: Optional[Dict[str, ModelPricingTier]] = None) -> None:
        self.catalog = catalog or DEFAULT_PRICING_CATALOG

    def compute_turn_cost(
        self,
        tier_name: str,
        static_prefix_tokens: int,
        dynamic_input_tokens: int,
        output_tokens: int,
        cache_mode: str = "none",
    ) -> float:
        if tier_name not in self.catalog:
            raise KeyError(f"Unknown model tier: {tier_name}")
        if static_prefix_tokens < 0 or dynamic_input_tokens < 0 or output_tokens < 0:
            raise ValueError("Token counts must be non-negative")
        tier = self.catalog[tier_name]
        if cache_mode == "none":
            in_usd = ((static_prefix_tokens + dynamic_input_tokens) / 1_000_000.0) * tier.input_per_1m_usd
        elif cache_mode == "write":
            in_usd = (
                (static_prefix_tokens / 1_000_000.0) * tier.cache_write_per_1m_usd
                + (dynamic_input_tokens / 1_000_000.0) * tier.input_per_1m_usd
            )
        elif cache_mode == "read":
            in_usd = (
                (static_prefix_tokens / 1_000_000.0) * tier.cache_read_per_1m_usd
                + (dynamic_input_tokens / 1_000_000.0) * tier.input_per_1m_usd
            )
        else:
            raise ValueError(f"Invalid cache_mode: {cache_mode}")
        out_usd = (output_tokens / 1_000_000.0) * tier.output_per_1m_usd
        return round(in_usd + out_usd, 8)

    def simulate_session(self, tier_name: str, turns: List[TurnUsage]) -> CacheSimulationResult:
        if not turns:
            raise ValueError("turns must be non-empty")
        if tier_name not in self.catalog:
            raise KeyError(f"Unknown model tier: {tier_name}")
        tier = self.catalog[tier_name]
        baseline = 0.0
        cached = 0.0
        cache_reads = 0
        eligible_turns = 0
        written_once = False

        for idx, t in enumerate(turns):
            baseline += self.compute_turn_cost(tier_name, t.static_prefix_tokens, t.dynamic_input_tokens, t.output_tokens, "none")
            if t.static_prefix_tokens >= 1024:
                eligible_turns += 1
                if not written_once or not t.cache_warm:
                    cached += self.compute_turn_cost(tier_name, t.static_prefix_tokens, t.dynamic_input_tokens, t.output_tokens, "write")
                    written_once = True
                else:
                    cached += self.compute_turn_cost(tier_name, t.static_prefix_tokens, t.dynamic_input_tokens, t.output_tokens, "read")
                    cache_reads += 1
            else:
                cached += self.compute_turn_cost(tier_name, t.static_prefix_tokens, t.dynamic_input_tokens, t.output_tokens, "none")

        savings = baseline - cached
        savings_pct = (savings / baseline * 100.0) if baseline > 0 else 0.0
        hit_ratio = (cache_reads / eligible_turns) if eligible_turns > 0 else 0.0

        # Break-even turns: write overhead = (cache_write_mult - 1.0); per-read saving = (1.0 - cache_read_mult)
        overhead = max(0.0, tier.cache_write_mult - 1.0)
        per_read_save = max(1e-9, 1.0 - tier.cache_read_mult)
        be_reads = int(math.ceil(overhead / per_read_save))
        break_even_turns = 1 + be_reads

        return CacheSimulationResult(
            tier_name=tier_name,
            turns=len(turns),
            baseline_usd=round(baseline, 6),
            cached_usd=round(cached, 6),
            savings_usd=round(savings, 6),
            savings_pct=round(savings_pct, 2),
            cache_hit_ratio=round(hit_ratio, 4),
            break_even_turns=break_even_turns,
        )


TASK_TIER_MAP: Dict[str, str] = {
    "lint": "mini",
    "format": "mini",
    "grep_triage": "mini",
    "commit_msg": "mini",
    "docstring": "mini",
    "unit_test_gen": "standard",
    "bugfix": "standard",
    "feature_impl": "standard",
    "code_review": "standard",
    "security_architecture": "frontier",
    "distributed_debug": "frontier",
    "migration_plan": "frontier",
}


class TieredModelRouter:
    """Deterministic multi-tier coding agent router with budget-aware downgrade protection."""

    def __init__(self, catalog: Optional[Dict[str, ModelPricingTier]] = None) -> None:
        self.catalog = catalog or DEFAULT_PRICING_CATALOG

    def select_tier(
        self,
        task_type: str,
        estimated_input_tokens: int,
        remaining_budget_usd: float,
        complexity_score: int = 5,
    ) -> Tuple[str, str]:
        if remaining_budget_usd <= 0:
            raise ValueError("remaining_budget_usd must be positive")
        base_tier = TASK_TIER_MAP.get(task_type.strip().lower(), "standard")
        if complexity_score >= 9 and base_tier == "standard":
            base_tier = "frontier"
        elif complexity_score <= 2 and base_tier == "standard":
            base_tier = "mini"

        # Downgrade deterministically if chosen tier would exceed remaining budget for 1 turn
        order = ["frontier", "standard", "mini"]
        start_idx = order.index(base_tier)
        for cand in order[start_idx:]:
            pricing = self.catalog[cand]
            est_cost = (estimated_input_tokens / 1_000_000.0) * pricing.input_per_1m_usd + (2000 / 1_000_000.0) * pricing.output_per_1m_usd
            if est_cost <= remaining_budget_usd:
                reason = "primary_route" if cand == base_tier else f"budget_downgrade_from_{base_tier}"
                return cand, reason
        return "mini", "floor_budget_clamp"
