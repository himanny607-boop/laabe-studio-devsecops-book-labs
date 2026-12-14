#!/usr/bin/env python3
"""
Book287 Companion Lab -- Module 2: D1 Edge Sharding, Causal Session Bookmarks & SWR Cache Planner.
Implements consistent-hash jurisdiction-pinned D1 shard routing, causal Read-Your-Own-Writes (RYOW)
session bookmarks, live stdlib sqlite3 parameterized D1 query/batch execution, and RFC 9111 SWR cache planning.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import bisect
import hashlib
import re
import sqlite3
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit


class JurisdictionD1ShardRouter:
    """Consistent-hash D1 shard router with strict regional jurisdiction pinning (eu / us / apac)."""

    VALID_JURISDICTIONS = frozenset({"eu", "us", "apac"})

    def __init__(self, shards_by_region: dict[str, list[str]], virtual_nodes: int = 32) -> None:
        if not shards_by_region:
            raise ValueError("shards_by_region must not be empty")
        if virtual_nodes < 1:
            raise ValueError("virtual_nodes must be >= 1")
        self.virtual_nodes = virtual_nodes
        self._rings: dict[str, tuple[list[int], list[str]]] = {}
        self._shards: dict[str, list[str]] = {}
        for region, shards in shards_by_region.items():
            reg = region.lower().strip()
            if reg not in self.VALID_JURISDICTIONS:
                raise ValueError(f"Unsupported jurisdiction: {region}")
            uniq = sorted(set(s.strip() for s in shards if s.strip()))
            if not uniq:
                raise ValueError(f"Region {reg} must contain at least one shard")
            self._shards[reg] = uniq
            pairs: list[tuple[int, str]] = []
            for s in uniq:
                for vn in range(virtual_nodes):
                    h = int(hashlib.sha256(f"{reg}:{s}#vn{vn}".encode("utf-8")).hexdigest()[:16], 16)
                    pairs.append((h, s))
            pairs.sort(key=lambda x: x[0])
            self._rings[reg] = ([p[0] for p in pairs], [p[1] for p in pairs])

    def route(self, tenant_id: str, jurisdiction: str) -> dict[str, str]:
        tid = tenant_id.strip()
        reg = jurisdiction.lower().strip()
        if not tid:
            raise ValueError("tenant_id must be non-empty")
        if reg not in self._rings:
            raise ValueError(f"Unknown or unconfigured jurisdiction: {jurisdiction}")
        keys, shards = self._rings[reg]
        h = int(hashlib.sha256(f"{reg}:{tid}".encode("utf-8")).hexdigest()[:16], 16)
        idx = bisect.bisect_left(keys, h)
        if idx == len(keys):
            idx = 0
        shard = shards[idx]
        return {"tenant_id": tid, "jurisdiction": reg, "shard_id": shard, "ring_hash_hex": f"{h:016x}"}

    def distribution_summary(self, tenant_ids: list[str], jurisdiction: str) -> dict[str, int]:
        counts = {s: 0 for s in self._shards[jurisdiction.lower().strip()]}
        for tid in tenant_ids:
            shard = self.route(tid, jurisdiction)["shard_id"]
            counts[shard] += 1
        return counts


@dataclass(frozen=True)
class SessionReadDecision:
    target_node: str
    served_lsn: int
    required_lsn: int
    causal_consistent: bool
    bookmark_token: str
    fallback_to_primary: bool


class D1SessionBookmarkManager:
    """Manages monotonic D1 LSN bookmarks for Read-Your-Own-Writes (RYOW) causal consistency."""

    def __init__(self, shard_id: str) -> None:
        self.shard_id = shard_id
        self.primary_lsn = 0
        self.replica_lsns: dict[str, int] = {}

    def register_replica(self, pop_code: str, initial_lsn: int = 0) -> None:
        if initial_lsn < 0 or initial_lsn > self.primary_lsn:
            raise ValueError("Replica LSN must be in [0, primary_lsn]")
        self.replica_lsns[pop_code.upper()] = initial_lsn

    def advance_replica(self, pop_code: str, new_lsn: int) -> None:
        code = pop_code.upper()
        if code not in self.replica_lsns:
            raise KeyError(f"Unknown replica PoP: {code}")
        if new_lsn < self.replica_lsns[code] or new_lsn > self.primary_lsn:
            raise ValueError("Replica LSN must advance monotonically without exceeding primary_lsn")
        self.replica_lsns[code] = new_lsn

    def encode_bookmark(self, lsn: int) -> str:
        raw = f"{self.shard_id}:{lsn}"
        tag = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        return f"bm_{self.shard_id}_{lsn}_{tag}"

    def parse_bookmark(self, token: str | None) -> int:
        if not token:
            return 0
        parts = token.split("_")
        if len(parts) < 4 or parts[0] != "bm":
            raise ValueError("Malformed D1 session bookmark")
        tag = parts[-1]
        lsn = int(parts[-2])
        shard = "_".join(parts[1:-2])
        if shard != self.shard_id:
            raise ValueError(f"Bookmark shard mismatch: {shard} != {self.shard_id}")
        expected = hashlib.sha256(f"{shard}:{lsn}".encode("utf-8")).hexdigest()[:12]
        if tag != expected:
            raise ValueError("Bookmark integrity checksum failed")
        return lsn

    def record_write(self) -> str:
        self.primary_lsn += 1
        return self.encode_bookmark(self.primary_lsn)

    def resolve_read(self, pop_code: str, bookmark_token: str | None = None, mode: str = "bookmark") -> SessionReadDecision:
        code = pop_code.upper()
        if mode == "first-primary":
            return SessionReadDecision(
                target_node=f"{self.shard_id}:primary",
                served_lsn=self.primary_lsn,
                required_lsn=self.primary_lsn,
                causal_consistent=True,
                bookmark_token=self.encode_bookmark(self.primary_lsn),
                fallback_to_primary=False,
            )
        req_lsn = self.parse_bookmark(bookmark_token)
        if mode == "first-unconstrained" and code in self.replica_lsns:
            r_lsn = self.replica_lsns[code]
            return SessionReadDecision(
                target_node=f"{self.shard_id}:replica:{code}",
                served_lsn=r_lsn,
                required_lsn=req_lsn,
                causal_consistent=(r_lsn >= req_lsn),
                bookmark_token=self.encode_bookmark(max(r_lsn, req_lsn)),
                fallback_to_primary=False,
            )
        if code in self.replica_lsns and self.replica_lsns[code] >= req_lsn:
            r_lsn = self.replica_lsns[code]
            return SessionReadDecision(
                target_node=f"{self.shard_id}:replica:{code}",
                served_lsn=r_lsn,
                required_lsn=req_lsn,
                causal_consistent=True,
                bookmark_token=self.encode_bookmark(r_lsn),
                fallback_to_primary=False,
            )
        return SessionReadDecision(
            target_node=f"{self.shard_id}:primary",
            served_lsn=self.primary_lsn,
            required_lsn=req_lsn,
            causal_consistent=True,
            bookmark_token=self.encode_bookmark(self.primary_lsn),
            fallback_to_primary=True,
        )


class SQLiteD1QueryGuard:
    """Parameterized SQL linter + live in-memory sqlite3 D1 batch executor with idempotent writes."""

    DANGEROUS_SQL = (
        re.compile(r";\s*(?:drop|alter|attach|detach|pragma\s+writable_schema)", re.I),
        re.compile(r"\bselect\s+\*\s+from\b", re.I),
    )

    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self.conn.execute(
            """
            CREATE TABLE edge_orders (
                order_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                amount_cents INTEGER NOT NULL CHECK(amount_cents >= 0),
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL
            ) STRICT;
            """
        )
        self.conn.execute("CREATE INDEX idx_orders_tenant_created ON edge_orders(tenant_id, created_at DESC);")
        self.conn.execute(
            """
            CREATE TABLE idempotency_log (
                idem_key TEXT PRIMARY KEY,
                payload_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            ) STRICT;
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    @classmethod
    def lint_query(cls, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> dict[str, Any]:
        issues: list[str] = []
        s = sql.strip()
        if not s:
            issues.append("Empty SQL statement")
        if "SELECT *" in s.upper():
            issues.append("Avoid SELECT *; list explicit columns to minimize D1 row payload")
        if s.upper().startswith("SELECT") and "LIMIT" not in s.upper():
            issues.append("SELECT query missing explicit LIMIT bound (row-read DoS guard)")
        if any(p.search(s) for p in cls.DANGEROUS_SQL):
            issues.append("Unsafe SQL construct detected")
        if re.search(r"(?:WHERE|VALUES)[^\n]*['\"][^'\"]+['\"]", s, re.I) and "?" not in s:
            issues.append("Literal value detected in WHERE/VALUES without '?' bind parameter")
        q_marks = s.count("?")
        if q_marks != len(params):
            issues.append(f"Parameter count mismatch: SQL expects {q_marks}, got {len(params)}")
        return {"safe": len(issues) == 0, "issues": issues, "placeholders": q_marks}

    def execute_idempotent_order_batch(
        self,
        idem_key: str,
        order_id: str,
        tenant_id: str,
        amount_cents: int,
        status: str,
        created_at: int,
    ) -> dict[str, Any]:
        if amount_cents < 0:
            raise ValueError("amount_cents must be >= 0")
        payload_hash = hashlib.sha256(f"{order_id}|{tenant_id}|{amount_cents}|{status}".encode("utf-8")).hexdigest()
        cur = self.conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE;")
            row = cur.execute("SELECT payload_hash FROM idempotency_log WHERE idem_key = ? LIMIT 1;", (idem_key,)).fetchone()
            if row is not None:
                cur.execute("ROLLBACK;")
                if row["payload_hash"] != payload_hash:
                    return {"applied": False, "status_code": 422, "reason": "idempotency_payload_mismatch"}
                return {"applied": False, "status_code": 200, "reason": "idempotent_replay", "order_id": order_id}
            cur.execute(
                "INSERT INTO idempotency_log (idem_key, payload_hash, created_at) VALUES (?, ?, ?);",
                (idem_key, payload_hash, created_at),
            )
            cur.execute(
                "INSERT INTO edge_orders (order_id, tenant_id, amount_cents, status, created_at) VALUES (?, ?, ?, ?, ?);",
                (order_id, tenant_id, amount_cents, status, created_at),
            )
            cur.execute("COMMIT;")
            return {"applied": True, "status_code": 201, "reason": "created", "order_id": order_id}
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    def query_tenant_orders(self, tenant_id: str, limit: int = 20) -> list[dict[str, Any]]:
        if not (1 <= limit <= 100):
            raise ValueError("limit must be in [1, 100]")
        sql = "SELECT order_id, tenant_id, amount_cents, status, created_at FROM edge_orders WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?;"
        lint = self.lint_query(sql, (tenant_id, limit))
        assert lint["safe"], f"Query lint failed: {lint['issues']}"
        rows = self.conn.execute(sql, (tenant_id, limit)).fetchall()
        return [dict(r) for r in rows]


class EdgeCacheSWRPlanner:
    """RFC 9111 edge Cache-Control planner with private-header leak protection & deterministic cache keys."""

    TRACKING_PARAMS = frozenset({"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid"})

    @classmethod
    def canonical_cache_key(cls, url: str, vary_headers: dict[str, str] | None = None) -> str:
        parts = urlsplit(url)
        q_items = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=False) if k.lower() not in cls.TRACKING_PARAMS]
        q_items.sort()
        canon_q = urlencode(q_items)
        base = f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path}"
        if canon_q:
            base += f"?{canon_q}"
        if vary_headers:
            v_str = "|".join(f"{k.lower()}={vary_headers[k].strip().lower()}" for k in sorted(vary_headers.keys()))
            base += f"#{v_str}"
        return base

    @staticmethod
    def build_cache_control(
        *,
        is_authenticated: bool,
        has_cookie: bool = False,
        s_maxage: int = 60,
        max_age: int = 10,
        swr_seconds: int = 300,
        sie_seconds: int = 600,
    ) -> dict[str, Any]:
        if is_authenticated or has_cookie:
            return {
                "cacheable_at_edge": False,
                "cache_control": "private, no-store, max-age=0",
                "vary": "Authorization, Cookie",
                "reason": "auth_or_cookie_isolation",
            }
        if s_maxage < 0 or max_age < 0 or swr_seconds < 0 or sie_seconds < 0:
            raise ValueError("TTL values must be >= 0")
        hdr = f"public, max-age={max_age}, s-maxage={s_maxage}, stale-while-revalidate={swr_seconds}, stale-if-error={sie_seconds}"
        return {
            "cacheable_at_edge": s_maxage > 0,
            "cache_control": hdr,
            "vary": "Accept-Encoding",
            "reason": "public_swr_edge_policy",
        }
