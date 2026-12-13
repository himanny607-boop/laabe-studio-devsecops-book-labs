#!/usr/bin/env python3
"""
Book253 Module 3 — Multi-Tenant PostgreSQL RLS Generator, Semantic Cache & RAG Cost Controller.
Zero-dependency Python 3.11+ engine implementing:
  - Safe PostgreSQL Row-Level Security (RLS) policy & transaction-scoped tenant context generator
  - Tenant-isolated Semantic Query Cache with cosine-similarity hit threshold & TTL eviction
  - 2027 pgvector (FP32 / halfvec / binary) vs Dedicated Vector DB TCO & Unit-Query Cost Calculator
  - Monthly Token + Storage Budget Circuit Breaker
"""
from __future__ import annotations

import dataclasses
import math
import re
from typing import Any, Sequence

from hybrid_rrf_rag_engine import cosine_distance

IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
TENANT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_\-]{1,63}$")


def generate_rls_migration_sql(
    *,
    table_name: str,
    app_role: str = "rag_app_user",
    tenant_column: str = "tenant_id",
    guc_setting: str = "app.current_tenant_id",
) -> str:
    """Generate hardened PostgreSQL ENABLE + FORCE RLS DDL with identifier injection protection."""
    for label, val in (("table_name", table_name), ("app_role", app_role), ("tenant_column", tenant_column)):
        if not IDENT_RE.fullmatch(val):
            raise ValueError(f"Unsafe SQL identifier for {label}: {val!r}")
    if not re.fullmatch(r"[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*", guc_setting):
        raise ValueError(f"Unsafe PostgreSQL GUC setting name: {guc_setting!r}")

    return "\n".join([
        f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;",
        f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY;",
        f"DROP POLICY IF EXISTS {table_name}_tenant_isolation ON {table_name};",
        f"CREATE POLICY {table_name}_tenant_isolation ON {table_name}",
        f"  AS RESTRICTIVE FOR ALL TO {app_role}",
        f"  USING ({tenant_column} = current_setting('{guc_setting}', true))",
        f"  WITH CHECK ({tenant_column} = current_setting('{guc_setting}', true));",
    ])


def build_transaction_tenant_prologue(tenant_id: str, *, guc_setting: str = "app.current_tenant_id") -> tuple[str, tuple[str, str]]:
    """Return parameterized set_config(..., true) transaction-local prologue safe for PgBouncer transaction pooling."""
    if not TENANT_ID_RE.fullmatch(tenant_id):
        raise ValueError(f"Invalid tenant_id format: {tenant_id!r}")
    if not re.fullmatch(r"[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*", guc_setting):
        raise ValueError(f"Unsafe PostgreSQL GUC setting name: {guc_setting!r}")
    return ("SELECT set_config($1, $2, true);", (guc_setting, tenant_id))


@dataclasses.dataclass
class CacheEntry:
    tenant_id: str
    query_embedding: tuple[float, ...]
    answer_payload: str
    expires_epoch: float
    hits: int = 0


class TenantSemanticCache:
    """Tenant-isolated semantic query cache preventing redundant embedding/LLM calls."""

    def __init__(self, *, similarity_threshold: float = 0.96, default_ttl_sec: float = 3600.0, max_entries_per_tenant: int = 500) -> None:
        if not (0.50 <= similarity_threshold <= 1.0):
            raise ValueError("similarity_threshold must be in [0.50, 1.0]")
        if default_ttl_sec <= 0 or max_entries_per_tenant < 1:
            raise ValueError("default_ttl_sec > 0 and max_entries_per_tenant >= 1 required")
        self.similarity_threshold = similarity_threshold
        self.default_ttl_sec = default_ttl_sec
        self.max_entries_per_tenant = max_entries_per_tenant
        self._store: dict[str, list[CacheEntry]] = {}
        self.total_hits = 0
        self.total_misses = 0

    def put(
        self,
        *,
        tenant_id: str,
        query_embedding: Sequence[float],
        answer_payload: str,
        now_epoch: float,
        ttl_sec: float | None = None,
    ) -> None:
        if not TENANT_ID_RE.fullmatch(tenant_id):
            raise ValueError(f"Invalid tenant_id: {tenant_id!r}")
        bucket = self._store.setdefault(tenant_id, [])
        bucket[:] = [e for e in bucket if e.expires_epoch > now_epoch]
        if len(bucket) >= self.max_entries_per_tenant:
            bucket.pop(0)
        bucket.append(
            CacheEntry(
                tenant_id=tenant_id,
                query_embedding=tuple(float(x) for x in query_embedding),
                answer_payload=answer_payload,
                expires_epoch=now_epoch + (ttl_sec if ttl_sec is not None else self.default_ttl_sec),
            )
        )

    def lookup(
        self,
        *,
        tenant_id: str,
        query_embedding: Sequence[float],
        now_epoch: float,
    ) -> tuple[bool, str | None, float]:
        """Return (hit, answer_payload, best_cosine_similarity) strictly within tenant_id."""
        bucket = self._store.get(tenant_id, [])
        best_entry: CacheEntry | None = None
        best_sim = -1.0
        for entry in bucket:
            if entry.expires_epoch <= now_epoch:
                continue
            sim = 1.0 - cosine_distance(query_embedding, entry.query_embedding)
            if sim > best_sim:
                best_sim = sim
                best_entry = entry
        if best_entry is not None and best_sim >= self.similarity_threshold:
            best_entry.hits += 1
            self.total_hits += 1
            return True, best_entry.answer_payload, round(best_sim, 6)
        self.total_misses += 1
        return False, None, round(max(0.0, best_sim), 6)

    def hit_rate(self) -> float:
        total = self.total_hits + self.total_misses
        return round(self.total_hits / total, 4) if total else 0.0


@dataclasses.dataclass(frozen=True)
class RagWorkloadSpec:
    total_chunks: int
    dimensions: int
    monthly_queries: int
    avg_context_tokens: int
    avg_output_tokens: int
    storage_type: str = "halfvec"  # vector, halfvec, bit
    semantic_cache_hit_rate: float = 0.25
    monthly_budget_usd: float = 500.0


def estimate_pgvector_vs_dedicated_tco(spec: RagWorkloadSpec) -> dict[str, Any]:
    """Model 2027 monthly TCO comparing PostgreSQL pgvector (single DB) vs Dedicated Vector DB."""
    if spec.total_chunks <= 0 or spec.dimensions <= 0 or spec.monthly_queries < 0 or spec.monthly_budget_usd <= 0:
        raise ValueError("Invalid RagWorkloadSpec numeric bounds")
    if not (0.0 <= spec.semantic_cache_hit_rate < 1.0):
        raise ValueError("semantic_cache_hit_rate must be in [0.0, 1.0)")

    bpd = {"vector": 4.0, "halfvec": 2.0, "bit": 0.125}.get(spec.storage_type.lower())
    if bpd is None:
        raise ValueError(f"Unsupported storage_type: {spec.storage_type}")

    index_gb = (spec.total_chunks * (math.ceil(spec.dimensions * bpd) + 320)) / (1024 ** 3)
    # Managed Postgres RAM + NVMe storage estimate (~$8.50 per GB RAM/month + $0.12/GB disk)
    pg_ram_gb = max(2.0, math.ceil(index_gb * 1.4))
    pg_infra_usd = round(pg_ram_gb * 8.50 + max(20.0, index_gb * 3.0) * 0.12, 2)

    # Dedicated SaaS Vector DB estimate: pod/storage + dual-write ETL sync ops overhead
    dedicated_infra_usd = round(max(70.0, index_gb * 18.0 + (spec.monthly_queries / 1_000_000) * 16.0 + 45.0), 2)

    # Effective LLM + Embedding inference cost after semantic cache savings
    uncached_queries = spec.monthly_queries * (1.0 - spec.semantic_cache_hit_rate)
    embed_usd = (uncached_queries * 40 / 1_000_000) * 0.02
    llm_input_usd = (uncached_queries * spec.avg_context_tokens / 1_000_000) * 0.15
    llm_output_usd = (uncached_queries * spec.avg_output_tokens / 1_000_000) * 0.60
    inference_usd = round(embed_usd + llm_input_usd + llm_output_usd, 2)

    pg_total = round(pg_infra_usd + inference_usd, 2)
    dedicated_total = round(dedicated_infra_usd + inference_usd, 2)
    savings_usd = round(dedicated_total - pg_total, 2)
    cost_per_1k_queries = round((pg_total / spec.monthly_queries) * 1000.0, 4) if spec.monthly_queries else 0.0

    util = pg_total / spec.monthly_budget_usd
    state = "CIRCUIT_OPEN" if util >= 1.0 else ("THROTTLE" if util >= 0.80 else "NORMAL")

    return {
        "storage_type": spec.storage_type.lower(),
        "estimated_index_gb": round(index_gb, 3),
        "pgvector_infra_usd": pg_infra_usd,
        "dedicated_vdb_infra_usd": dedicated_infra_usd,
        "inference_usd": inference_usd,
        "pgvector_total_usd": pg_total,
        "dedicated_vdb_total_usd": dedicated_total,
        "monthly_savings_usd": savings_usd,
        "cost_per_1k_queries_usd": cost_per_1k_queries,
        "budget_utilization_pct": round(util * 100.0, 2),
        "circuit_breaker_state": state,
    }
