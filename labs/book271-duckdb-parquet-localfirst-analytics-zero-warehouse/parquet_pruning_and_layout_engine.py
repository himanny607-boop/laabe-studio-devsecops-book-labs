#!/usr/bin/env python3
"""
Book271 Companion Lab -- Parquet Pruning, Row-Group Layout & Small-File Compaction Engine.
Zero-dependency Python 3.11+ analytical storage engineering simulator covering:
  - Columnar storage & codec compression ratio estimation (NONE, SNAPPY, ZSTD, GZIP)
  - Row-group sizing & target file layout planning
  - Min/Max zone-map & bloom-filter row-group pruning simulation (sorted vs unsorted)
  - Small-file bin-packing compaction planner
  - Columnar projection pushdown & late-materialization I/O cost calculator
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from typing import Any

CODEC_COMPRESSION_FACTORS: dict[str, float] = {
    "NONE": 1.00,
    "UNCOMPRESSED": 1.00,
    "SNAPPY": 2.40,
    "ZSTD_L1": 3.30,
    "ZSTD_L3": 3.85,
    "ZSTD_L6": 4.20,
    "GZIP": 4.05,
}

CODEC_DECODE_MBPS_PER_CORE: dict[str, float] = {
    "NONE": 4200.0,
    "UNCOMPRESSED": 4200.0,
    "SNAPPY": 1850.0,
    "ZSTD_L1": 1450.0,
    "ZSTD_L3": 1250.0,
    "ZSTD_L6": 1050.0,
    "GZIP": 340.0,
}

ENCODING_MULTIPLIERS: dict[str, float] = {
    "PLAIN": 1.00,
    "DICTIONARY": 0.42,
    "RLE": 0.28,
    "DELTA_BINARY_PACKED": 0.55,
}


@dataclass(frozen=True)
class ParquetColumnSpec:
    name: str
    raw_bytes_per_row: float
    encoding: str = "PLAIN"
    null_ratio: float = 0.0

    def effective_uncompressed_bytes_per_row(self) -> float:
        enc_mult = ENCODING_MULTIPLIERS.get(self.encoding.upper(), 1.0)
        non_null = max(0.0, min(1.0, 1.0 - self.null_ratio))
        # Validity bitmap overhead ~0.125 bytes/row
        return round(self.raw_bytes_per_row * non_null * enc_mult + 0.125, 4)


@dataclass(frozen=True)
class RowGroupStats:
    group_id: int
    row_count: int
    compressed_bytes: int
    min_val: Any
    max_val: Any
    bloom_bits: int = 0
    bloom_mask: int = 0
    bloom_hashes: int = 3


def _bloom_hash_positions(value: str, num_bits: int, num_hashes: int) -> list[int]:
    positions: list[int] = []
    for i in range(num_hashes):
        h = hashlib.sha256(f"{i}:{value}".encode("utf-8")).digest()
        val = int.from_bytes(h[:8], "big")
        positions.append(val % num_bits)
    return positions


def build_row_group_bloom(values: list[str], num_bits: int = 4096, num_hashes: int = 3) -> int:
    if num_bits <= 0 or num_hashes <= 0:
        raise ValueError("num_bits and num_hashes must be positive")
    mask = 0
    for v in values:
        for pos in _bloom_hash_positions(str(v), num_bits, num_hashes):
            mask |= 1 << pos
    return mask


def bloom_might_contain(mask: int, value: str, num_bits: int = 4096, num_hashes: int = 3) -> bool:
    if num_bits <= 0 or mask == 0:
        return False
    for pos in _bloom_hash_positions(str(value), num_bits, num_hashes):
        if not (mask & (1 << pos)):
            return False
    return True


def estimate_parquet_footprint(
    row_count: int,
    columns: list[ParquetColumnSpec],
    *,
    codec: str = "ZSTD_L3",
    target_row_group_mb: float = 128.0,
) -> dict[str, Any]:
    if row_count <= 0:
        raise ValueError("row_count must be positive")
    if not columns:
        raise ValueError("columns must not be empty")
    codec_key = codec.upper()
    if codec_key not in CODEC_COMPRESSION_FACTORS:
        raise ValueError(f"Unsupported codec: {codec}")
    if target_row_group_mb <= 0:
        raise ValueError("target_row_group_mb must be positive")

    raw_bytes_per_row = sum(c.raw_bytes_per_row for c in columns)
    encoded_bytes_per_row = sum(c.effective_uncompressed_bytes_per_row() for c in columns)
    comp_factor = CODEC_COMPRESSION_FACTORS[codec_key]
    compressed_bytes_per_row = encoded_bytes_per_row / comp_factor

    raw_total_mb = (row_count * raw_bytes_per_row) / (1024 * 1024)
    compressed_total_mb = (row_count * compressed_bytes_per_row) / (1024 * 1024)
    # Estimate footer metadata (~1.8 KB per row group per 10 columns)
    row_groups = max(1, math.ceil(compressed_total_mb / target_row_group_mb))
    rows_per_group = math.ceil(row_count / row_groups)
    footer_mb = (row_groups * max(1, len(columns)) * 220) / (1024 * 1024)
    final_parquet_mb = compressed_total_mb + footer_mb

    decode_mbps = CODEC_DECODE_MBPS_PER_CORE[codec_key]
    single_core_scan_s = (raw_total_mb / decode_mbps) if decode_mbps > 0 else 0.0

    return {
        "row_count": row_count,
        "column_count": len(columns),
        "codec": codec_key,
        "raw_total_mb": round(raw_total_mb, 3),
        "parquet_total_mb": round(final_parquet_mb, 3),
        "overall_compression_ratio": round(raw_total_mb / max(final_parquet_mb, 1e-6), 2),
        "recommended_row_groups": row_groups,
        "rows_per_row_group": rows_per_group,
        "footer_overhead_mb": round(footer_mb, 4),
        "est_single_core_full_scan_s": round(single_core_scan_s, 3),
    }


def simulate_zone_map_pruning(
    row_groups: list[RowGroupStats],
    *,
    predicate_min: Any = None,
    predicate_max: Any = None,
    equality_value: Any = None,
) -> dict[str, Any]:
    """
    Simulate Parquet min/max zone-map + optional Bloom filter pruning across row groups.
    Range predicate is closed [predicate_min, predicate_max] if bounds are given.
    """
    if not row_groups:
        raise ValueError("row_groups must not be empty")

    total_groups = len(row_groups)
    total_bytes = sum(rg.compressed_bytes for rg in row_groups)
    total_rows = sum(rg.row_count for rg in row_groups)

    scanned_ids: list[int] = []
    skipped_by_zonemap = 0
    skipped_by_bloom = 0
    scanned_bytes = 0
    scanned_rows = 0

    for rg in row_groups:
        if equality_value is not None:
            if equality_value < rg.min_val or equality_value > rg.max_val:
                skipped_by_zonemap += 1
                continue
            if rg.bloom_bits > 0 and rg.bloom_mask != 0:
                if not bloom_might_contain(rg.bloom_mask, str(equality_value), rg.bloom_bits, rg.bloom_hashes):
                    skipped_by_bloom += 1
                    continue
        else:
            if predicate_min is not None and rg.max_val < predicate_min:
                skipped_by_zonemap += 1
                continue
            if predicate_max is not None and rg.min_val > predicate_max:
                skipped_by_zonemap += 1
                continue
        scanned_ids.append(rg.group_id)
        scanned_bytes += rg.compressed_bytes
        scanned_rows += rg.row_count

    skipped_total = skipped_by_zonemap + skipped_by_bloom
    skip_ratio = skipped_total / total_groups
    io_reduction_pct = ((total_bytes - scanned_bytes) / total_bytes * 100.0) if total_bytes > 0 else 0.0
    speedup = (total_bytes / scanned_bytes) if scanned_bytes > 0 else float(total_groups)

    return {
        "total_row_groups": total_groups,
        "scanned_row_groups": len(scanned_ids),
        "skipped_by_zonemap": skipped_by_zonemap,
        "skipped_by_bloom": skipped_by_bloom,
        "skip_ratio": round(skip_ratio, 4),
        "total_bytes": total_bytes,
        "scanned_bytes": scanned_bytes,
        "io_reduction_pct": round(io_reduction_pct, 2),
        "est_io_speedup_x": round(speedup, 2),
        "scanned_rows": scanned_rows,
        "total_rows": total_rows,
        "scanned_group_ids": scanned_ids,
    }


def plan_small_file_compaction(
    file_sizes_mb: list[float],
    *,
    target_file_mb: float = 128.0,
    small_file_threshold_mb: float = 32.0,
) -> dict[str, Any]:
    """First-Fit Decreasing bin-packing planner to compact small Parquet files into target-sized files."""
    if target_file_mb <= 0 or small_file_threshold_mb <= 0:
        raise ValueError("Thresholds must be positive")
    if any(sz < 0 for sz in file_sizes_mb):
        raise ValueError("File sizes must be non-negative")

    small_files = sorted([sz for sz in file_sizes_mb if sz < small_file_threshold_mb], reverse=True)
    healthy_files = [sz for sz in file_sizes_mb if sz >= small_file_threshold_mb]

    bins: list[list[float]] = []
    bin_sums: list[float] = []
    for sz in small_files:
        placed = False
        for idx, cur in enumerate(bin_sums):
            if cur + sz <= target_file_mb:
                bins[idx].append(sz)
                bin_sums[idx] += sz
                placed = True
                break
        if not placed:
            bins.append([sz])
            bin_sums.append(sz)

    before_count = len(file_sizes_mb)
    after_count = len(healthy_files) + len(bins)
    file_reduction_pct = ((before_count - after_count) / before_count * 100.0) if before_count > 0 else 0.0
    total_before_mb = round(sum(file_sizes_mb), 4)
    total_after_mb = round(sum(healthy_files) + sum(bin_sums), 4)

    return {
        "files_before": before_count,
        "small_files_detected": len(small_files),
        "healthy_files_untouched": len(healthy_files),
        "compacted_output_bins": len(bins),
        "files_after": after_count,
        "file_count_reduction_pct": round(file_reduction_pct, 2),
        "total_mb_before": total_before_mb,
        "total_mb_after": total_after_mb,
        "data_loss_mb": round(abs(total_before_mb - total_after_mb), 6),
        "avg_compacted_bin_mb": round(sum(bin_sums) / len(bin_sums), 2) if bin_sums else 0.0,
    }


def estimate_projection_and_late_materialization(
    columns: list[ParquetColumnSpec],
    projected_names: list[str],
    *,
    row_count: int,
    filter_selectivity: float = 0.05,
    codec: str = "ZSTD_L3",
) -> dict[str, Any]:
    """Compare full-row scan vs Parquet column projection pushdown + late materialization."""
    if not columns or row_count <= 0:
        raise ValueError("columns must be non-empty and row_count > 0")
    if not (0.0 <= filter_selectivity <= 1.0):
        raise ValueError("filter_selectivity must be in [0.0, 1.0]")
    col_map = {c.name: c for c in columns}
    unknown = [n for n in projected_names if n not in col_map]
    if unknown:
        raise ValueError(f"Unknown projected columns: {unknown}")
    if not projected_names:
        raise ValueError("projected_names must not be empty")

    comp = CODEC_COMPRESSION_FACTORS.get(codec.upper(), 3.85)
    full_mb = sum(c.effective_uncompressed_bytes_per_row() for c in columns) * row_count / (1024 * 1024 * comp)
    proj_mb = sum(col_map[n].effective_uncompressed_bytes_per_row() for n in projected_names) * row_count / (1024 * 1024 * comp)
    # Late materialization reads filter column(s) fully (~1st col) and payload cols only for matching row groups/rows
    filter_col_mb = col_map[projected_names[0]].effective_uncompressed_bytes_per_row() * row_count / (1024 * 1024 * comp)
    payload_mb = max(0.0, proj_mb - filter_col_mb) * max(filter_selectivity, 0.02)
    late_mat_mb = filter_col_mb + payload_mb

    return {
        "full_width_mb": round(full_mb, 3),
        "projected_mb": round(proj_mb, 3),
        "late_materialized_mb": round(late_mat_mb, 3),
        "projection_savings_pct": round((1.0 - proj_mb / max(full_mb, 1e-9)) * 100.0, 2),
        "total_io_savings_pct": round((1.0 - late_mat_mb / max(full_mb, 1e-9)) * 100.0, 2),
    }
