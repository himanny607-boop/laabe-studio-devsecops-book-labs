#!/usr/bin/env python3
"""
Book275 Companion Lab -- PostgreSQL Index Advisor, Keyset Pagination, MVCC HOT Bloat & Autovacuum Planner.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class IndexWorkloadSpec:
    table_rows: int
    equality_cols: tuple[str, ...]
    range_col: str | None = None
    include_cols: tuple[str, ...] = ()
    partial_predicate: str | None = None
    data_kind: str = "scalar"  # scalar | jsonb | array | tsvector | append_only_ts
    physical_correlation: float = 0.0  # -1.0 to 1.0
    selectivity: float = 0.01  # fraction of rows matched (0..1)


def recommend_index_strategy(spec: IndexWorkloadSpec) -> dict[str, Any]:
    """Recommend PostgreSQL index access method & column ordering using Equality-Before-Range rule."""
    if spec.table_rows <= 0:
        raise ValueError("table_rows must be positive")
    if not (0.0 < spec.selectivity <= 1.0):
        raise ValueError("selectivity must be in (0, 1]")

    if spec.data_kind in ("jsonb", "array", "tsvector"):
        method = "GIN"
        key_cols = list(spec.equality_cols)
        rationale = f"GIN inverted index accelerates containment/full-text lookups on {spec.data_kind}."
    elif spec.data_kind == "append_only_ts" and abs(spec.physical_correlation) >= 0.92 and spec.table_rows >= 1_000_000:
        method = "BRIN"
        key_cols = [spec.range_col] if spec.range_col else list(spec.equality_cols)
        rationale = "High physical correlation (>=0.92) on append-only time-series yields 99%+ smaller BRIN block-range index."
    else:
        method = "BTREE"
        key_cols = list(spec.equality_cols)
        if spec.range_col and spec.range_col not in key_cols:
            key_cols.append(spec.range_col)
        rationale = "B-Tree follows Equality-Before-Range ordering for minimal leaf scan span."

    supports_index_only = method == "BTREE" and len(spec.include_cols) > 0
    partial_savings_pct = round((1.0 - spec.selectivity) * 100.0, 2) if spec.partial_predicate else 0.0
    ddl_cols = ", ".join(key_cols) if key_cols else "id"
    ddl = f"CREATE INDEX CONCURRENTLY idx_target ON target_table USING {method} ({ddl_cols})"
    if method == "BTREE" and spec.include_cols:
        ddl += f" INCLUDE ({', '.join(spec.include_cols)})"
    if spec.partial_predicate:
        ddl += f" WHERE {spec.partial_predicate}"
    ddl += ";"

    return {
        "access_method": method,
        "key_columns": key_cols,
        "include_columns": list(spec.include_cols) if method == "BTREE" else [],
        "supports_index_only_scan": supports_index_only,
        "partial_index_size_reduction_pct": partial_savings_pct,
        "estimated_matched_rows": max(1, int(round(spec.table_rows * spec.selectivity))),
        "ddl": ddl,
        "rationale": rationale,
    }


def estimate_btree_size_and_depth(
    rows: int,
    avg_key_bytes: int,
    *,
    fillfactor: int = 90,
    page_bytes: int = 8192,
) -> dict[str, Any]:
    """Estimate PostgreSQL B-Tree leaf pages, tree height (depth), and MB footprint."""
    if rows <= 0 or avg_key_bytes <= 0:
        raise ValueError("rows and avg_key_bytes must be positive")
    if not (10 <= fillfactor <= 100):
        raise ValueError("fillfactor must be between 10 and 100")

    usable_page = int((page_bytes - 24 - 16) * (fillfactor / 100.0))
    aligned_key = ((avg_key_bytes + 7) // 8) * 8
    entry_bytes = 4 + 8 + aligned_key
    entries_per_page = max(1, usable_page // entry_bytes)
    leaf_pages = math.ceil(rows / entries_per_page)

    internal_pages = 0
    level_pages = leaf_pages
    depth = 1
    while level_pages > 1:
        level_pages = math.ceil(level_pages / max(2, entries_per_page))
        internal_pages += level_pages
        depth += 1

    total_pages = 1 + leaf_pages + internal_pages
    size_mb = round((total_pages * page_bytes) / (1024 * 1024), 2)
    return {
        "rows": rows,
        "entries_per_page": entries_per_page,
        "leaf_pages": leaf_pages,
        "internal_pages": internal_pages,
        "total_pages": total_pages,
        "tree_depth": depth,
        "estimated_size_mb": size_mb,
    }


def compare_offset_vs_keyset(
    total_rows: int,
    page_size: int,
    page_number: int,
    *,
    btree_depth: int = 4,
    us_per_row_discard: float = 0.35,
    us_per_page_io: float = 120.0,
) -> dict[str, Any]:
    """Quantify O(N) OFFSET degradation vs O(log N + K) keyset cursor pagination."""
    if total_rows <= 0 or page_size <= 0 or page_number <= 0:
        raise ValueError("total_rows, page_size, and page_number must be positive")
    offset = (page_number - 1) * page_size
    offset_rows_touched = min(total_rows, offset + page_size)
    keyset_rows_touched = min(page_size, max(0, total_rows - offset))

    offset_ms = round((offset_rows_touched * us_per_row_discard + (offset_rows_touched / 100.0) * us_per_page_io) / 1000.0, 3)
    keyset_ms = round((btree_depth * us_per_page_io + keyset_rows_touched * us_per_row_discard) / 1000.0, 3)
    speedup = round(offset_ms / max(0.001, keyset_ms), 2)
    return {
        "page_number": page_number,
        "offset": offset,
        "offset_rows_touched": offset_rows_touched,
        "keyset_rows_touched": keyset_rows_touched,
        "offset_latency_ms": offset_ms,
        "keyset_latency_ms": keyset_ms,
        "speedup_factor": speedup,
    }


def simulate_mvcc_hot_bloat(
    live_tuples: int,
    updates_per_hour: int,
    hours_between_vacuums: float,
    *,
    updates_indexed_column: bool,
    table_fillfactor: int = 100,
    avg_tuple_bytes: int = 160,
) -> dict[str, Any]:
    """Model MVCC dead-tuple bloat and Heap-Only Tuple (HOT) index-write avoidance."""
    if live_tuples <= 0 or updates_per_hour < 0 or hours_between_vacuums < 0:
        raise ValueError("Invalid tuple/update counts")
    total_updates = int(round(updates_per_hour * hours_between_vacuums))
    if not updates_indexed_column and table_fillfactor <= 90:
        hot_eligible_ratio = min(0.95, 0.50 + (100 - table_fillfactor) * 0.025)
    elif not updates_indexed_column and table_fillfactor < 100:
        hot_eligible_ratio = 0.35
    else:
        hot_eligible_ratio = 0.0

    hot_updates = int(round(total_updates * hot_eligible_ratio))
    non_hot_updates = total_updates - hot_updates
    dead_tuples_remaining = int(round(non_hot_updates + hot_updates * 0.25))
    bloat_ratio = round(dead_tuples_remaining / max(1, live_tuples + dead_tuples_remaining), 4)
    wasted_mb = round((dead_tuples_remaining * (avg_tuple_bytes + 24)) / (1024 * 1024), 2)
    recommended_fillfactor = 80 if (not updates_indexed_column and updates_per_hour >= live_tuples * 0.05) else 90 if not updates_indexed_column else 100

    return {
        "total_updates": total_updates,
        "hot_updates": hot_updates,
        "non_hot_index_writes": non_hot_updates,
        "hot_ratio": round(hot_eligible_ratio, 4),
        "dead_tuples_remaining": dead_tuples_remaining,
        "bloat_pct": round(bloat_ratio * 100.0, 2),
        "wasted_heap_mb": wasted_mb,
        "recommended_fillfactor": recommended_fillfactor,
    }


def plan_autovacuum_and_xid_safety(
    live_tuples: int,
    current_xid_age: int,
    tx_per_second: float,
    *,
    autovacuum_freeze_max_age: int = 200_000_000,
    hard_wraparound_limit: int = 2_000_000_000,
) -> dict[str, Any]:
    """Compute per-table autovacuum overrides and XID wraparound runway."""
    if live_tuples <= 0 or tx_per_second <= 0:
        raise ValueError("live_tuples and tx_per_second must be positive")
    if current_xid_age < 0:
        raise ValueError("current_xid_age cannot be negative")

    if live_tuples >= 50_000_000:
        scale_factor = 0.005
        threshold = 5000
    elif live_tuples >= 5_000_000:
        scale_factor = 0.01
        threshold = 2000
    elif live_tuples >= 500_000:
        scale_factor = 0.02
        threshold = 1000
    else:
        scale_factor = 0.05
        threshold = 500

    trigger_dead_tuples = int(round(threshold + scale_factor * live_tuples))
    remaining_to_freeze = max(0, autovacuum_freeze_max_age - current_xid_age)
    remaining_to_wrap = max(0, hard_wraparound_limit - current_xid_age)
    days_to_anti_wraparound = round(remaining_to_freeze / (tx_per_second * 86400.0), 2)
    days_to_hard_shutdown = round(remaining_to_wrap / (tx_per_second * 86400.0), 2)

    if current_xid_age >= int(hard_wraparound_limit * 0.75) or days_to_hard_shutdown <= 7.0:
        urgency = "CRITICAL"
    elif current_xid_age >= autovacuum_freeze_max_age or days_to_anti_wraparound <= 3.0:
        urgency = "HIGH"
    else:
        urgency = "HEALTHY"

    return {
        "recommended_scale_factor": scale_factor,
        "recommended_threshold": threshold,
        "trigger_dead_tuples": trigger_dead_tuples,
        "xid_age_pct_of_limit": round((current_xid_age / hard_wraparound_limit) * 100.0, 2),
        "days_to_anti_wraparound_vacuum": days_to_anti_wraparound,
        "days_to_hard_wraparound_shutdown": days_to_hard_shutdown,
        "urgency": urgency,
        "alter_table_sql": (
            f"ALTER TABLE target_table SET ("
            f"autovacuum_vacuum_scale_factor = {scale_factor}, "
            f"autovacuum_vacuum_threshold = {threshold}, "
            f"autovacuum_analyze_scale_factor = {round(scale_factor / 2.0, 4)});"
        ),
    }
