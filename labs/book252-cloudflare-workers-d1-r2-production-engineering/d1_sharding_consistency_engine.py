#!/usr/bin/env python3
"""
Book252 Module 2 — D1 Multi-Tenant Sharding, SQL Safety & Read-Replica Session Engine.
Zero-dependency Python 3.11+ engine modeling:
  - Consistent-hashing + jurisdiction-pinned D1 shard routing (eu/us/apac)
  - Static SQLite/D1 SQL safety analyzer (SQLi, unbounded scans, forbidden PRAGMAs)
  - Read-replica bookmark / causal session consistency (Read-Your-Own-Writes)
  - Write-behind batch coalescer with idempotency deduplication & backoff planning
  - Expand-contract zero-downtime DDL migration validator
"""
from __future__ import annotations

import bisect
import dataclasses
import hashlib
import re
from typing import Any


@dataclasses.dataclass(frozen=True)
class D1Shard:
    shard_id: str
    binding_name: str
    jurisdiction: str  # "us", "eu", "apac", "global"
    max_writes_per_sec: int = 800
    read_only: bool = False


class D1ShardRouter:
    """Consistent-hash + jurisdiction-aware multi-tenant D1 router with enterprise tenant pinning."""

    def __init__(self, shards: list[D1Shard], *, virtual_nodes: int = 64) -> None:
        if not shards:
            raise ValueError("At least one D1Shard is required")
        if virtual_nodes < 1:
            raise ValueError("virtual_nodes must be >= 1")
        self._shards: dict[str, D1Shard] = {}
        self._by_jurisdiction: dict[str, list[D1Shard]] = {}
        self._rings: dict[str, tuple[list[int], list[str]]] = {}
        self._pins: dict[str, str] = {}
        self._vnodes = virtual_nodes

        for s in shards:
            if s.shard_id in self._shards:
                raise ValueError(f"Duplicate shard_id: {s.shard_id}")
            self._shards[s.shard_id] = s
            self._by_jurisdiction.setdefault(s.jurisdiction.lower(), []).append(s)

        for jur, s_list in self._by_jurisdiction.items():
            self._rings[jur] = self._build_ring(s_list)
        self._rings["*"] = self._build_ring(list(shards))

    def _hash_int(self, key: str) -> int:
        return int.from_bytes(hashlib.sha256(key.encode("utf-8")).digest()[:8], "big")

    def _build_ring(self, s_list: list[D1Shard]) -> tuple[list[int], list[str]]:
        pairs: list[tuple[int, str]] = []
        for s in sorted(s_list, key=lambda x: x.shard_id):
            for vn in range(self._vnodes):
                pairs.append((self._hash_int(f"{s.shard_id}#vn{vn}"), s.shard_id))
        pairs.sort(key=lambda x: x[0])
        return [p[0] for p in pairs], [p[1] for p in pairs]

    def pin_tenant(self, tenant_id: str, shard_id: str) -> None:
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id must be non-empty")
        if shard_id not in self._shards:
            raise KeyError(f"Unknown shard_id: {shard_id}")
        self._pins[tenant_id] = shard_id

    def unpin_tenant(self, tenant_id: str) -> bool:
        return self._pins.pop(tenant_id, None) is not None

    def route(self, tenant_id: str, *, jurisdiction: str | None = None, require_writable: bool = True) -> D1Shard:
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id must be non-empty")
        if tenant_id in self._pins:
            pinned = self._shards[self._pins[tenant_id]]
            if jurisdiction and pinned.jurisdiction.lower() != jurisdiction.lower():
                raise ValueError(
                    f"Tenant '{tenant_id}' pinned to jurisdiction '{pinned.jurisdiction}', requested '{jurisdiction}'"
                )
            if require_writable and pinned.read_only:
                raise RuntimeError(f"Pinned shard '{pinned.shard_id}' is read-only")
            return pinned

        jur_key = jurisdiction.lower() if jurisdiction else "*"
        if jur_key not in self._rings:
            raise KeyError(f"No D1 shards registered for jurisdiction '{jurisdiction}'")
        hashes, ids = self._rings[jur_key]
        h = self._hash_int(tenant_id)
        idx = bisect.bisect_left(hashes, h) % len(ids)

        checked: set[str] = set()
        for step in range(len(ids)):
            sid = ids[(idx + step) % len(ids)]
            if sid in checked:
                continue
            checked.add(sid)
            cand = self._shards[sid]
            if not require_writable or not cand.read_only:
                return cand
        raise RuntimeError(f"No writable D1 shard available for jurisdiction '{jur_key}'")

    def distribution_report(self, tenant_ids: list[str], *, jurisdiction: str | None = None) -> dict[str, int]:
        counts: dict[str, int] = {}
        for tid in tenant_ids:
            s = self.route(tid, jurisdiction=jurisdiction, require_writable=False)
            counts[s.shard_id] = counts.get(s.shard_id, 0) + 1
        return counts


# --- Static SQL Safety Analyzer for D1 / SQLite ---

SQL_INTERP_RE = re.compile(r"(\$\{[^}]+\}|%\([a-zA-Z0-9_]+\)s|\+\s*['\"]|f['\"].*SELECT|f['\"].*INSERT|f['\"].*UPDATE|f['\"].*DELETE)", re.IGNORECASE)
FORBIDDEN_PRAGMA_RE = re.compile(r"\bPRAGMA\s+(synchronous\s*=\s*OFF|journal_mode\s*=\s*MEMORY|ignore_check_constraints\s*=\s*ON|writable_schema\s*=\s*ON)", re.IGNORECASE)
SELECT_STAR_NO_LIMIT_RE = re.compile(r"^\s*SELECT\s+\*\s+FROM\s+\w+(?!.*\bLIMIT\b)", re.IGNORECASE | re.DOTALL)
DELETE_NO_WHERE_RE = re.compile(r"^\s*DELETE\s+FROM\s+\w+\s*;?\s*$", re.IGNORECASE)
UPDATE_NO_WHERE_RE = re.compile(r"^\s*UPDATE\s+\w+\s+SET\b(?![\s\S]*\bWHERE\b)", re.IGNORECASE)
MULTI_STMT_RE = re.compile(r";\s*\S+")


@dataclasses.dataclass(frozen=True)
class SqlAuditIssue:
    code: str
    severity: str
    message: str


def audit_d1_sql(sql: str, *, allow_multi_statement: bool = False) -> list[SqlAuditIssue]:
    """Inspect SQL intended for Cloudflare D1 for injection, lock risk, and unbounded reads."""
    issues: list[SqlAuditIssue] = []
    if not isinstance(sql, str) or not sql.strip():
        return [SqlAuditIssue("SQL000", "HIGH", "Empty SQL statement")]
    clean = sql.strip()
    if SQL_INTERP_RE.search(clean):
        issues.append(SqlAuditIssue("SQL001", "CRITICAL", "Dynamic string interpolation detected; use D1 .bind(?) placeholders"))
    if FORBIDDEN_PRAGMA_RE.search(clean):
        issues.append(SqlAuditIssue("SQL002", "CRITICAL", "Unsafe SQLite PRAGMA undermines durability or schema integrity"))
    if DELETE_NO_WHERE_RE.match(clean):
        issues.append(SqlAuditIssue("SQL003", "CRITICAL", "Unbounded DELETE without WHERE clause"))
    if UPDATE_NO_WHERE_RE.match(clean):
        issues.append(SqlAuditIssue("SQL004", "CRITICAL", "Unbounded UPDATE without WHERE clause"))
    if SELECT_STAR_NO_LIMIT_RE.match(clean):
        issues.append(SqlAuditIssue("SQL005", "MEDIUM", "Unbounded SELECT * without LIMIT risks D1 rows-read billing spike"))
    if not allow_multi_statement and MULTI_STMT_RE.search(clean):
        issues.append(SqlAuditIssue("SQL006", "HIGH", "Multiple statements detected in single prepared query"))
    if re.search(r"\bLIKE\s+['\"]%", clean, re.IGNORECASE):
        issues.append(SqlAuditIssue("SQL007", "MEDIUM", "Leading wildcard LIKE '%...' forces full table scan on D1"))
    return issues


# --- D1 Read-Replication Session Consistency Manager ---

@dataclasses.dataclass
class ReplicaNode:
    region: str
    lsn: int
    latency_ms: float


class D1SessionBookmarkManager:
    """Models Cloudflare D1 Sessions API causal bookmarks (Read-Your-Own-Writes)."""

    def __init__(self, primary_region: str = "wnam") -> None:
        self.primary_region = primary_region
        self._primary_lsn = 0
        self._replicas: dict[str, ReplicaNode] = {
            primary_region: ReplicaNode(primary_region, 0, 12.0)
        }

    def register_replica(self, region: str, *, lag_lsn: int = 0, latency_ms: float = 8.0) -> None:
        if lag_lsn < 0 or latency_ms <= 0:
            raise ValueError("lag_lsn must be >= 0 and latency_ms > 0")
        self._replicas[region] = ReplicaNode(region, max(0, self._primary_lsn - lag_lsn), latency_ms)

    def commit_write(self) -> str:
        self._primary_lsn += 1
        self._replicas[self.primary_region].lsn = self._primary_lsn
        return self.encode_bookmark(self._primary_lsn)

    def advance_replica(self, region: str, to_lsn: int) -> None:
        if region not in self._replicas:
            raise KeyError(f"Unknown replica region: {region}")
        self._replicas[region].lsn = min(self._primary_lsn, max(self._replicas[region].lsn, to_lsn))

    @staticmethod
    def encode_bookmark(lsn: int) -> str:
        if lsn < 0:
            raise ValueError("lsn must be >= 0")
        sig = hashlib.sha256(f"d1-bookmark-v1:{lsn}".encode("utf-8")).hexdigest()[:12]
        return f"bm1:{lsn}:{sig}"

    @staticmethod
    def decode_bookmark(token: str) -> int:
        parts = token.split(":")
        if len(parts) != 3 or parts[0] != "bm1":
            raise ValueError("Malformed D1 session bookmark")
        lsn = int(parts[1])
        expected = D1SessionBookmarkManager.encode_bookmark(lsn)
        if token != expected:
            raise ValueError("Tampered D1 session bookmark signature")
        return lsn

    def select_read_node(self, preferred_region: str, *, bookmark: str | None = None, mode: str = "bookmark") -> tuple[str, bool]:
        """Return (selected_region, served_from_replica) guaranteeing RYOW when bookmark is supplied."""
        if mode == "first-primary":
            return self.primary_region, False
        if mode == "first-unconstrained":
            if preferred_region in self._replicas:
                return preferred_region, preferred_region != self.primary_region
            return self.primary_region, False
        if mode != "bookmark":
            raise ValueError(f"Unsupported session mode: {mode}")

        required_lsn = self.decode_bookmark(bookmark) if bookmark else 0
        pref = self._replicas.get(preferred_region)
        if pref and pref.lsn >= required_lsn:
            return pref.region, pref.region != self.primary_region
        # Fallback to lowest-latency caught-up replica, else primary
        eligible = [n for n in self._replicas.values() if n.lsn >= required_lsn]
        if eligible:
            best = min(eligible, key=lambda n: n.latency_ms)
            return best.region, best.region != self.primary_region
        return self.primary_region, False


# --- Write-Behind Batch Coalescer with Idempotency Deduplication ---

class WriteBatchCoalescer:
    """Coalesces high-frequency edge writes into bounded D1 batch transactions with idempotency."""

    def __init__(self, *, max_batch_size: int = 50, max_writes_per_sec: int = 800) -> None:
        if max_batch_size < 1 or max_writes_per_sec < 1:
            raise ValueError("max_batch_size and max_writes_per_sec must be >= 1")
        self.max_batch_size = max_batch_size
        self.max_writes_per_sec = max_writes_per_sec
        self._seen_keys: set[str] = set()
        self._buffer: list[dict[str, Any]] = []

    def enqueue(self, idempotency_key: str, statement: dict[str, Any]) -> bool:
        if not idempotency_key or not idempotency_key.strip():
            raise ValueError("idempotency_key must be non-empty")
        if idempotency_key in self._seen_keys:
            return False
        self._seen_keys.add(idempotency_key)
        self._buffer.append({"key": idempotency_key, **statement})
        return True

    def drain_batches(self) -> list[list[dict[str, Any]]]:
        batches: list[list[dict[str, Any]]] = []
        while self._buffer:
            batches.append(self._buffer[: self.max_batch_size])
            self._buffer = self._buffer[self.max_batch_size :]
        return batches

    @staticmethod
    def retry_backoff_ms(attempt: int, *, base_ms: int = 100, cap_ms: int = 10000) -> int:
        if attempt < 1:
            raise ValueError("attempt must be >= 1")
        return min(cap_ms, base_ms * (2 ** (attempt - 1)))

    def estimate_utilization_pct(self, incoming_wps: float) -> float:
        if incoming_wps < 0:
            raise ValueError("incoming_wps must be >= 0")
        return round((incoming_wps / self.max_writes_per_sec) * 100.0, 2)


# --- Expand-Contract Zero-Downtime DDL Migration Validator ---

DESTRUCTIVE_DDL_RE = re.compile(
    r"\b(DROP\s+TABLE|DROP\s+COLUMN|ALTER\s+TABLE\s+\w+\s+RENAME\s+COLUMN|TRUNCATE)\b",
    re.IGNORECASE,
)


def validate_d1_migration(filename: str, sql: str, *, allow_contract_phase: bool = False) -> dict[str, Any]:
    """Validate D1 migration naming, idempotency, and expand-contract safety."""
    errors: list[str] = []
    if not re.fullmatch(r"\d{4}_[a-z0-9_]+\.sql", filename):
        errors.append(f"Migration filename '{filename}' must match NNNN_snake_case.sql")
    if re.search(r"\bCREATE\s+TABLE\b", sql, re.IGNORECASE) and not re.search(
        r"\bCREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\b", sql, re.IGNORECASE
    ):
        errors.append("CREATE TABLE must use IF NOT EXISTS for idempotent replay")
    if re.search(r"\bCREATE\s+(UNIQUE\s+)?INDEX\b", sql, re.IGNORECASE) and not re.search(
        r"\bIF\s+NOT\s+EXISTS\b", sql, re.IGNORECASE
    ):
        errors.append("CREATE INDEX must use IF NOT EXISTS for idempotent replay")
    if not allow_contract_phase and DESTRUCTIVE_DDL_RE.search(sql):
        errors.append("Destructive DDL detected outside explicit contract phase")
    return {"filename": filename, "valid": len(errors) == 0, "errors": errors}
