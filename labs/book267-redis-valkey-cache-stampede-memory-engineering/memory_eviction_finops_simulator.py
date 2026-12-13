#!/usr/bin/env python3
"""
Book267 Companion Lab -- Module 3: High-Throughput Memory Sizing, Eviction & Cluster FinOps Simulator.
Models Redis/Valkey internal data-structure memory (SDS, Listpack vs Dict Hash, ZSet, HLL, Bitmap),
jemalloc fragmentation & CoW fork headroom, LRU vs LFU eviction quality, BigKey risk classification,
and cluster topology FinOps TCO optimization.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import math
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

JEMALLOC_SIZE_CLASSES = [
    8, 16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256,
    320, 384, 448, 512, 640, 768, 896, 1024, 1280, 1536, 1792,
    2048, 2560, 3072, 3584, 4096, 5120, 6144, 7168, 8192, 10240,
    12288, 14336, 16384, 20480, 24576, 28672, 32768, 40960, 49152,
    57344, 65536,
]


def jemalloc_alloc_size(raw_bytes: int) -> int:
    """Round an allocation up to the nearest jemalloc size class (4KB pages above 64KB)."""
    if raw_bytes <= 0:
        return 0
    for sc in JEMALLOC_SIZE_CLASSES:
        if raw_bytes <= sc:
            return sc
    return int(math.ceil(raw_bytes / 4096) * 4096)


def estimate_sds_bytes(payload_len: int) -> int:
    """Estimate Redis/Valkey Simple Dynamic String (SDS) allocated size including header & null terminator."""
    if payload_len < 0:
        raise ValueError("payload_len must be >= 0")
    if payload_len < 32:
        hdr = 1  # sdshdr5
    elif payload_len < 256:
        hdr = 3  # sdshdr8
    elif payload_len < 65536:
        hdr = 5  # sdshdr16
    else:
        hdr = 9  # sdshdr32
    return jemalloc_alloc_size(hdr + payload_len + 1)


def estimate_key_memory_bytes(
    data_type: str,
    key_len: int,
    item_count: int = 1,
    avg_field_len: int = 12,
    avg_value_len: int = 32,
    has_ttl: bool = True,
    hash_max_listpack_entries: int = 512,
    hash_max_listpack_value: int = 64,
) -> dict[str, Any]:
    """Estimate per-key RAM footprint including dictEntry, robj, SDS, TTL entry, and encoding choice."""
    dict_entry = jemalloc_alloc_size(24)  # key ptr + val ptr + next ptr
    robj_overhead = jemalloc_alloc_size(16)
    key_sds = estimate_sds_bytes(key_len)
    ttl_overhead = jemalloc_alloc_size(24) if has_ttl else 0
    base = dict_entry + robj_overhead + key_sds + ttl_overhead

    dt = data_type.lower()
    encoding = dt
    if dt == "string":
        if avg_value_len <= 44:
            encoding = "embstr"
            payload = jemalloc_alloc_size(16 + 3 + avg_value_len + 1)
            total = dict_entry + key_sds + ttl_overhead + payload
        else:
            encoding = "raw"
            total = base + estimate_sds_bytes(avg_value_len)
    elif dt == "hash":
        if item_count <= hash_max_listpack_entries and max(avg_field_len, avg_value_len) <= hash_max_listpack_value:
            encoding = "listpack"
            compact_body = 7 + item_count * (avg_field_len + avg_value_len + 4)
            total = base + jemalloc_alloc_size(compact_body)
        else:
            encoding = "hashtable"
            per_entry = jemalloc_alloc_size(24) + estimate_sds_bytes(avg_field_len) + estimate_sds_bytes(avg_value_len)
            ht_buckets = 1 << max(2, int(math.ceil(math.log2(max(4, item_count)))))
            total = base + jemalloc_alloc_size(ht_buckets * 8) + item_count * per_entry
    elif dt == "zset":
        if item_count <= 128 and avg_value_len <= 64:
            encoding = "listpack"
            total = base + jemalloc_alloc_size(7 + item_count * (avg_value_len + 12))
        else:
            encoding = "skiplist"
            per_node = jemalloc_alloc_size(48) + jemalloc_alloc_size(24) + estimate_sds_bytes(avg_value_len)
            total = base + item_count * per_node
    elif dt == "hll":
        encoding = "hyperloglog_dense"
        total = base + 12304  # Fixed ~12KB HyperLogLog register array
    elif dt == "bitmap":
        encoding = "bitmap_string"
        bit_bytes = max(1, (item_count + 7) // 8)
        total = base + estimate_sds_bytes(bit_bytes)
    else:
        raise ValueError(f"Unsupported data_type: {data_type}")

    return {
        "data_type": dt,
        "encoding": encoding,
        "estimated_bytes": int(total),
        "is_compact_encoding": encoding in ("embstr", "listpack", "hyperloglog_dense"),
    }


def classify_bigkey_risk(
    key_name: str,
    data_type: str,
    estimated_bytes: int,
    element_count: int = 1,
) -> dict[str, Any]:
    """Classify BigKey latency/replication risk using production thresholds (10KB string / 5K elements / 1MB total)."""
    reasons: list[str] = []
    severity = "OK"
    dt = data_type.lower()
    if dt == "string" and estimated_bytes >= 100 * 1024:
        severity = "CRITICAL"
        reasons.append("String payload >= 100KB stalls event loop and network serialization.")
    elif dt == "string" and estimated_bytes >= 10 * 1024:
        severity = "WARNING"
        reasons.append("String payload >= 10KB increases P99 tail latency under high QPS.")
    if dt in ("hash", "zset", "list", "set"):
        if element_count >= 50000 or estimated_bytes >= 1024 * 1024:
            severity = "CRITICAL"
            reasons.append(f"Collection has {element_count} elements ({estimated_bytes} bytes) risking O(N) stalls.")
        elif element_count >= 5000 or estimated_bytes >= 256 * 1024:
            severity = "WARNING"
            reasons.append(f"Collection exceeds 5,000 elements or 256KB; prefer HSCAN/ZSCAN or bucket sharding.")
    return {
        "key": key_name,
        "data_type": dt,
        "estimated_bytes": estimated_bytes,
        "element_count": element_count,
        "severity": severity,
        "reasons": reasons,
    }


class EvictionPolicySimulator:
    """Compare LRU vs LFU hit ratios under Zipfian + scan-pollution workloads."""

    def __init__(self, capacity: int, policy: str = "lfu") -> None:
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        if policy not in ("lru", "lfu"):
            raise ValueError("policy must be 'lru' or 'lfu'")
        self.capacity = capacity
        self.policy = policy
        self._lru: OrderedDict[str, int] = OrderedDict()
        self._freq: dict[str, int] = {}
        self._order: int = 0
        self._last_touch: dict[str, int] = {}
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def access(self, key: str) -> bool:
        self._order += 1
        if key in self._lru:
            self.hits += 1
            self._lru.move_to_end(key)
            self._freq[key] = min(255, self._freq.get(key, 1) + 1)
            self._last_touch[key] = self._order
            return True

        self.misses += 1
        if len(self._lru) >= self.capacity:
            self.evictions += 1
            if self.policy == "lru":
                victim, _ = self._lru.popitem(last=False)
            else:
                # LFU: evict lowest frequency, break ties by oldest touch
                victim = min(self._lru.keys(), key=lambda k: (self._freq.get(k, 1), self._last_touch.get(k, 0)))
                del self._lru[victim]
            self._freq.pop(victim, None)
            self._last_touch.pop(victim, None)

        self._lru[key] = 1
        self._freq[key] = 1
        self._last_touch[key] = self._order
        return False

    def hit_ratio(self) -> float:
        total = self.hits + self.misses
        return round(self.hits / total, 4) if total else 0.0


@dataclass(frozen=True)
class CapacityPlan:
    dataset_gb: float
    fragmentation_ratio: float
    cow_write_dirty_ratio: float
    replica_count_per_shard: int
    shard_ram_gb: float
    shard_count: int
    total_nodes: int
    required_effective_gb: float
    safe_maxmemory_per_shard_gb: float
    monthly_managed_usd: float
    monthly_valkey_selfhosted_usd: float
    monthly_savings_usd: float


def calculate_cluster_capacity_and_finops(
    dataset_gb: float,
    fragmentation_ratio: float = 1.25,
    cow_write_dirty_ratio: float = 0.25,
    shard_ram_gb: float = 32.0,
    replica_count_per_shard: int = 1,
    managed_gb_month_usd: float = 14.5,
    valkey_node_month_usd: float = 165.0,
) -> CapacityPlan:
    """
    Calculate safe Redis/Valkey cluster shard count (incorporating jemalloc fragmentation +
    RDB/AOF fork Copy-on-Write margin) and compare managed cloud vs self-hosted Valkey FinOps TCO.
    """
    if dataset_gb <= 0 or shard_ram_gb <= 0:
        raise ValueError("dataset_gb and shard_ram_gb must be positive")
    if fragmentation_ratio < 1.0:
        raise ValueError("fragmentation_ratio must be >= 1.0")
    if not (0.0 <= cow_write_dirty_ratio <= 0.8):
        raise ValueError("cow_write_dirty_ratio must be in [0.0, 0.8]")

    required_effective = dataset_gb * fragmentation_ratio
    # Keep safe maxmemory leaving room for OS + CoW fork dirty pages
    safe_usable_fraction = max(0.35, 0.85 - cow_write_dirty_ratio)
    safe_maxmem_per_shard = round(shard_ram_gb * safe_usable_fraction, 2)
    shard_count = max(1, int(math.ceil(required_effective / safe_maxmem_per_shard)))
    total_nodes = shard_count * (1 + replica_count_per_shard)
    managed_cost = round(total_nodes * shard_ram_gb * managed_gb_month_usd, 2)
    selfhosted_cost = round(total_nodes * valkey_node_month_usd, 2)
    savings = round(managed_cost - selfhosted_cost, 2)
    return CapacityPlan(
        dataset_gb=round(dataset_gb, 2),
        fragmentation_ratio=fragmentation_ratio,
        cow_write_dirty_ratio=cow_write_dirty_ratio,
        replica_count_per_shard=replica_count_per_shard,
        shard_ram_gb=shard_ram_gb,
        shard_count=shard_count,
        total_nodes=total_nodes,
        required_effective_gb=round(required_effective, 2),
        safe_maxmemory_per_shard_gb=safe_maxmem_per_shard,
        monthly_managed_usd=managed_cost,
        monthly_valkey_selfhosted_usd=selfhosted_cost,
        monthly_savings_usd=savings,
    )
