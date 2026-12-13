#!/usr/bin/env python3
"""
Book267 Companion Lab -- Module 2: Cache Stampede Defense, XFetch, Singleflight & HotKey Engine.
Implements deterministic Probabilistic Early Expiration (XFetch), TTL jitter, Singleflight request
coalescing, Stale-While-Revalidate (SWR), negative caching with Bloom filter guard, monotonic
fencing-token distributed lease locks, and hot-key sharding / frequency detection.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass
from typing import Any, Callable


@dataclass
class CacheEntry:
    key: str
    value: Any
    created_at: float
    expires_at: float
    stale_until: float
    compute_delta_s: float
    is_negative: bool = False


class CountingBloomGuard:
    """Zero-dependency bit-array Bloom filter to block non-existent key cache penetration."""

    def __init__(self, bit_size: int = 4096, num_hashes: int = 4) -> None:
        if bit_size < 64 or num_hashes < 1:
            raise ValueError("bit_size must be >= 64 and num_hashes >= 1")
        self.bit_size = bit_size
        self.num_hashes = num_hashes
        self._bits = bytearray((bit_size + 7) // 8)
        self.items_added = 0

    def _positions(self, key: str) -> list[int]:
        raw = key.encode("utf-8")
        h1 = int.from_bytes(hashlib.sha256(raw).digest()[:8], "big")
        h2 = int.from_bytes(hashlib.blake2b(raw, digest_size=8).digest(), "big") | 1
        return [(h1 + i * h2) % self.bit_size for i in range(self.num_hashes)]

    def add(self, key: str) -> None:
        for pos in self._positions(key):
            self._bits[pos >> 3] |= 1 << (pos & 7)
        self.items_added += 1

    def might_contain(self, key: str) -> bool:
        for pos in self._positions(key):
            if not (self._bits[pos >> 3] & (1 << (pos & 7))):
                return False
        return True

    def estimated_fp_rate(self) -> float:
        if self.items_added == 0:
            return 0.0
        exponent = -self.num_hashes * self.items_added / self.bit_size
        return round((1.0 - math.exp(exponent)) ** self.num_hashes, 6)


def compute_jittered_ttl(base_ttl_s: float, jitter_ratio: float = 0.15, seed: int | None = None) -> float:
    """Apply symmetric bounded jitter to prevent synchronized mass-expiration cliffs."""
    if base_ttl_s <= 0:
        raise ValueError("base_ttl_s must be positive")
    if not (0.0 <= jitter_ratio <= 0.5):
        raise ValueError("jitter_ratio must be in [0.0, 0.5]")
    rng = random.Random(seed)
    factor = 1.0 + rng.uniform(-jitter_ratio, jitter_ratio)
    return round(max(1.0, base_ttl_s * factor), 4)


def xfetch_should_recompute(
    now_s: float,
    expires_at_s: float,
    compute_delta_s: float,
    beta: float = 1.0,
    uniform_sample: float = 0.5,
) -> bool:
    """
    Optimal Probabilistic Cache Stampede Prevention (Vattani et al., XFetch):
    Recompute early when now - delta * beta * ln(u) >= expires_at.
    """
    if beta <= 0:
        raise ValueError("beta must be > 0")
    if not (0.0 < uniform_sample <= 1.0):
        raise ValueError("uniform_sample must be in (0.0, 1.0]")
    if now_s >= expires_at_s:
        return True
    delta = max(0.0001, compute_delta_s)
    margin = -delta * beta * math.log(uniform_sample)
    return (now_s + margin) >= expires_at_s


class StampedeProtectedCache:
    """
    In-memory deterministic simulator of Redis/Valkey cache combining:
    - Bloom filter penetration guard
    - Negative sentinel caching (short TTL for missing DB keys)
    - XFetch probabilistic early refresh
    - Stale-While-Revalidate (SWR)
    - Singleflight request coalescing (prevents thundering herd on cold/expired keys)
    """

    def __init__(
        self,
        default_ttl_s: float = 60.0,
        swr_grace_s: float = 30.0,
        negative_ttl_s: float = 10.0,
        jitter_ratio: float = 0.10,
        xfetch_beta: float = 1.0,
        bloom_guard: CountingBloomGuard | None = None,
    ) -> None:
        self.default_ttl_s = default_ttl_s
        self.swr_grace_s = swr_grace_s
        self.negative_ttl_s = negative_ttl_s
        self.jitter_ratio = jitter_ratio
        self.xfetch_beta = xfetch_beta
        self.bloom_guard = bloom_guard
        self._store: dict[str, CacheEntry] = {}
        self.stats = {
            "hits": 0,
            "misses": 0,
            "xfetch_refreshes": 0,
            "swr_stale_serves": 0,
            "negative_hits": 0,
            "bloom_blocks": 0,
            "origin_calls": 0,
            "coalesced_waiters": 0,
        }

    def get_or_load(
        self,
        key: str,
        now_s: float,
        loader: Callable[[str], tuple[Any, float]],
        uniform_sample: float = 0.5,
        ttl_seed: int | None = None,
    ) -> tuple[Any, str]:
        """Fetch key with full stampede & penetration defenses. Returns (value, status)."""
        if self.bloom_guard is not None and not self.bloom_guard.might_contain(key):
            self.stats["bloom_blocks"] += 1
            return None, "BLOOM_BLOCKED"

        entry = self._store.get(key)
        if entry is not None:
            if entry.is_negative and now_s < entry.expires_at:
                self.stats["negative_hits"] += 1
                return None, "NEGATIVE_HIT"
            if not entry.is_negative and now_s < entry.expires_at:
                if xfetch_should_recompute(
                    now_s=now_s,
                    expires_at_s=entry.expires_at,
                    compute_delta_s=entry.compute_delta_s,
                    beta=self.xfetch_beta,
                    uniform_sample=uniform_sample,
                ):
                    self.stats["xfetch_refreshes"] += 1
                    val = self._refresh_from_origin(key, now_s, loader, ttl_seed)
                    return val, "XFETCH_REFRESH"
                self.stats["hits"] += 1
                return entry.value, "HIT"
            if not entry.is_negative and now_s < entry.stale_until:
                self.stats["swr_stale_serves"] += 1
                old_val = entry.value
                # Trigger background-style refresh after returning stale value
                self._refresh_from_origin(key, now_s, loader, ttl_seed)
                return old_val, "SWR_STALE_SERVE"

        self.stats["misses"] += 1
        val = self._refresh_from_origin(key, now_s, loader, ttl_seed)
        return val, ("NEGATIVE_MISS" if val is None else "MISS_LOADED")

    def simulate_concurrent_burst(
        self,
        key: str,
        now_s: float,
        concurrency: int,
        loader: Callable[[str], tuple[Any, float]],
        singleflight_enabled: bool = True,
    ) -> dict[str, Any]:
        """Simulate N simultaneous requests hitting a cold/expired key with or without singleflight."""
        if concurrency < 1:
            raise ValueError("concurrency must be >= 1")
        if self.bloom_guard is not None and not self.bloom_guard.might_contain(key):
            self.stats["bloom_blocks"] += concurrency
            return {"origin_calls": 0, "coalesced": 0, "status": "BLOOM_BLOCKED", "value": None}

        entry = self._store.get(key)
        if entry is not None and now_s < entry.expires_at:
            self.stats["hits"] += concurrency
            return {"origin_calls": 0, "coalesced": 0, "status": "ALL_HIT", "value": entry.value}

        if singleflight_enabled:
            self.stats["misses"] += 1
            val = self._refresh_from_origin(key, now_s, loader, ttl_seed=7)
            waiters = concurrency - 1
            self.stats["coalesced_waiters"] += waiters
            return {"origin_calls": 1, "coalesced": waiters, "status": "SINGLEFLIGHT_COALESCED", "value": val}

        val = None
        for idx in range(concurrency):
            self.stats["misses"] += 1
            val = self._refresh_from_origin(key, now_s, loader, ttl_seed=idx)
        return {"origin_calls": concurrency, "coalesced": 0, "status": "STAMPEDE_UNPROTECTED", "value": val}

    def _refresh_from_origin(
        self,
        key: str,
        now_s: float,
        loader: Callable[[str], tuple[Any, float]],
        ttl_seed: int | None,
    ) -> Any:
        self.stats["origin_calls"] += 1
        val, compute_delta_s = loader(key)
        if val is None:
            self._store[key] = CacheEntry(
                key=key,
                value=None,
                created_at=now_s,
                expires_at=now_s + self.negative_ttl_s,
                stale_until=now_s + self.negative_ttl_s,
                compute_delta_s=max(0.001, compute_delta_s),
                is_negative=True,
            )
            return None
        ttl = compute_jittered_ttl(self.default_ttl_s, self.jitter_ratio, seed=ttl_seed)
        self._store[key] = CacheEntry(
            key=key,
            value=val,
            created_at=now_s,
            expires_at=now_s + ttl,
            stale_until=now_s + ttl + self.swr_grace_s,
            compute_delta_s=max(0.001, compute_delta_s),
            is_negative=False,
        )
        return val


@dataclass
class LeaseRecord:
    owner_id: str
    fencing_token: int
    expires_at: float


class FencingLeaseLockManager:
    """
    Redis/Valkey distributed lease lock with compare-and-delete owner verification and
    strictly monotonic fencing tokens (prevents GC-pause zombie writers from corrupting state).
    """

    def __init__(self) -> None:
        self._leases: dict[str, LeaseRecord] = {}
        self._token_seq: int = 0
        self._highest_committed_token: dict[str, int] = {}

    def acquire(self, resource: str, owner_id: str, now_s: float, ttl_s: float) -> LeaseRecord | None:
        if ttl_s <= 0:
            raise ValueError("ttl_s must be positive")
        cur = self._leases.get(resource)
        if cur is not None and now_s < cur.expires_at:
            return None
        self._token_seq += 1
        rec = LeaseRecord(owner_id=owner_id, fencing_token=self._token_seq, expires_at=now_s + ttl_s)
        self._leases[resource] = rec
        return rec

    def renew(self, resource: str, owner_id: str, fencing_token: int, now_s: float, ttl_s: float) -> bool:
        cur = self._leases.get(resource)
        if cur is None or now_s >= cur.expires_at:
            return False
        if cur.owner_id != owner_id or cur.fencing_token != fencing_token:
            return False
        cur.expires_at = now_s + ttl_s
        return True

    def release(self, resource: str, owner_id: str, fencing_token: int) -> bool:
        """Atomic Lua-equivalent compare-and-delete: rejects release by non-owner or stale token."""
        cur = self._leases.get(resource)
        if cur is None or cur.owner_id != owner_id or cur.fencing_token != fencing_token:
            return False
        del self._leases[resource]
        return True

    def validate_fenced_write(self, resource: str, fencing_token: int) -> bool:
        """Downstream storage gate rejecting stale zombie writes with lower fencing token."""
        last = self._highest_committed_token.get(resource, 0)
        if fencing_token <= last:
            return False
        self._highest_committed_token[resource] = fencing_token
        return True


class HotKeyDetectorAndSharder:
    """Detect hot-key skew in Redis/Valkey clusters and map hot keys to deterministic replica shards."""

    def __init__(self, skew_threshold_ratio: float = 0.05) -> None:
        self.skew_threshold_ratio = skew_threshold_ratio
        self._counts: dict[str, int] = {}
        self.total_ops = 0

    def record(self, key: str, count: int = 1) -> None:
        self._counts[key] = self._counts.get(key, 0) + count
        self.total_ops += count

    def detect_hot_keys(self, top_n: int = 5) -> list[dict[str, Any]]:
        if self.total_ops == 0:
            return []
        ranked = sorted(self._counts.items(), key=lambda kv: (-kv[1], kv[0]))[:top_n]
        hot: list[dict[str, Any]] = []
        for key, cnt in ranked:
            ratio = cnt / self.total_ops
            if ratio >= self.skew_threshold_ratio:
                hot.append({"key": key, "ops": cnt, "traffic_share": round(ratio, 4)})
        return hot

    @staticmethod
    def sharded_read_key(base_key: str, client_id: str, shard_count: int = 8) -> str:
        """Deterministically route hot-key reads across N suffixed replicas to spread single-slot QPS."""
        if shard_count < 2:
            raise ValueError("shard_count must be >= 2")
        digest = hashlib.sha256(f"{base_key}:{client_id}".encode("utf-8")).digest()
        slot = int.from_bytes(digest[:4], "big") % shard_count
        return f"{base_key}:shard:{slot}"

    @staticmethod
    def all_write_fanout_keys(base_key: str, shard_count: int = 8) -> list[str]:
        if shard_count < 2:
            raise ValueError("shard_count must be >= 2")
        return [f"{base_key}:shard:{i}" for i in range(shard_count)]
