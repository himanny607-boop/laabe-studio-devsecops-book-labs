#!/usr/bin/env python3
"""
Book281 Companion Lab -- Module 2: Live SQLite WAL + FTS5 Knowledge Graph, Hybrid RRF Search & Vector-Clock Sync Engine.
Uses Python 3.11+ built-in sqlite3 strictly (zero third-party dependencies).
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from dataclasses import dataclass
from typing import Any

_WIKILINK_RE = re.compile(r"\[\[([A-Za-z0-9_\-\s/]+?)(?:\|[^\]]+)?\]\]")
_TOKEN_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class ParsedNote:
    note_id: str
    title: str
    body: str
    tags: tuple[str, ...]
    visibility: str
    source: str
    wikilinks: tuple[str, ...]
    content_sha256: str


def parse_markdown_note(note_id: str, raw_markdown: str) -> ParsedNote:
    """Parse deterministic YAML frontmatter, body, and [[wikilinks]] from a local Markdown note."""
    meta: dict[str, str] = {}
    body = raw_markdown
    lines = raw_markdown.splitlines()
    if lines and lines[0].strip() == "---":
        end_idx = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                end_idx = idx
                break
        if end_idx is not None:
            for ln in lines[1:end_idx]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    meta[k.strip().lower()] = v.strip().strip("'\"")
            body = "\n".join(lines[end_idx + 1 :]).strip()

    title = meta.get("title") or note_id
    raw_tags = meta.get("tags", "").strip("[]")
    tags = tuple(sorted({t.strip().lower() for t in raw_tags.split(",") if t.strip()}))
    visibility = meta.get("visibility", "shared").lower()
    source = meta.get("source", "authored").lower()
    links = tuple(sorted({m.group(1).strip().lower().replace(" ", "-") for m in _WIKILINK_RE.finditer(body)}))
    sha = hashlib.sha256(raw_markdown.encode("utf-8")).hexdigest()
    return ParsedNote(
        note_id=note_id.strip().lower(),
        title=title,
        body=body,
        tags=tags,
        visibility=visibility,
        source=source,
        wikilinks=links,
        content_sha256=sha,
    )


def compute_local_hash_embedding(text: str, dims: int = 32) -> list[float]:
    """Deterministic zero-dependency local feature-hashing unit vector for offline hybrid RRF search."""
    vec = [0.0] * dims
    tokens = _TOKEN_RE.findall(text.lower())
    if not tokens:
        return vec
    for tok in tokens:
        h = hashlib.sha256(tok.encode("utf-8")).digest()
        idx = int.from_bytes(h[:4], "big") % dims
        sign = 1.0 if (h[4] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        vec = [v / norm for v in vec]
    return vec


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    return sum(x * y for x, y in zip(a, b))


class LocalSQLiteKnowledgeBase:
    """Real SQLite WAL + FTS5 + Backlink Graph + Hybrid RRF Search Engine (zero external deps)."""

    def __init__(self, db_path: str = ":memory:", embedding_dims: int = 32) -> None:
        self.db_path = db_path
        self.embedding_dims = embedding_dims
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self.conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON;")
        cur.execute("PRAGMA busy_timeout = 5000;")
        if self.db_path != ":memory:":
            cur.execute("PRAGMA journal_mode = WAL;")
            cur.execute("PRAGMA synchronous = NORMAL;")
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS notes (
                note_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                visibility TEXT NOT NULL,
                source TEXT NOT NULL,
                content_sha256 TEXT NOT NULL,
                embedding_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS links (
                src_id TEXT NOT NULL,
                dst_id TEXT NOT NULL,
                PRIMARY KEY (src_id, dst_id),
                FOREIGN KEY (src_id) REFERENCES notes(note_id) ON DELETE CASCADE
            );
            CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(
                note_id UNINDEXED,
                title,
                body,
                tags
            );
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def upsert_note(self, note_id: str, raw_markdown: str) -> dict[str, Any]:
        """Incrementally index note using SHA-256 content-hash deduplication."""
        parsed = parse_markdown_note(note_id, raw_markdown)
        cur = self.conn.cursor()
        row = cur.execute("SELECT content_sha256 FROM notes WHERE note_id = ?", (parsed.note_id,)).fetchone()
        if row is not None and row["content_sha256"] == parsed.content_sha256:
            return {"note_id": parsed.note_id, "action": "skipped_unchanged", "sha256": parsed.content_sha256}

        emb = compute_local_hash_embedding(f"{parsed.title} {' '.join(parsed.tags)} {parsed.body}", dims=self.embedding_dims)
        cur.execute(
            """
            INSERT INTO notes (note_id, title, body, tags_json, visibility, source, content_sha256, embedding_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(note_id) DO UPDATE SET
                title=excluded.title,
                body=excluded.body,
                tags_json=excluded.tags_json,
                visibility=excluded.visibility,
                source=excluded.source,
                content_sha256=excluded.content_sha256,
                embedding_json=excluded.embedding_json
            """,
            (
                parsed.note_id,
                parsed.title,
                parsed.body,
                json.dumps(list(parsed.tags)),
                parsed.visibility,
                parsed.source,
                parsed.content_sha256,
                json.dumps(emb),
            ),
        )
        cur.execute("DELETE FROM notes_fts WHERE note_id = ?", (parsed.note_id,))
        cur.execute(
            "INSERT INTO notes_fts (note_id, title, body, tags) VALUES (?, ?, ?, ?)",
            (parsed.note_id, parsed.title, parsed.body, " ".join(parsed.tags)),
        )
        cur.execute("DELETE FROM links WHERE src_id = ?", (parsed.note_id,))
        for dst in parsed.wikilinks:
            cur.execute("INSERT OR IGNORE INTO links (src_id, dst_id) VALUES (?, ?)", (parsed.note_id, dst))
        self.conn.commit()
        return {"note_id": parsed.note_id, "action": "indexed", "sha256": parsed.content_sha256, "links": len(parsed.wikilinks)}

    def search_fts5(self, query: str, include_private: bool = False, limit: int = 10) -> list[dict[str, Any]]:
        """Run native SQLite FTS5 BM25 search with private-vault isolation."""
        terms = _TOKEN_RE.findall(query.lower())
        if not terms:
            return []
        fts_query = " OR ".join(terms)
        sql = """
            SELECT n.note_id, n.title, n.visibility, bm25(notes_fts) AS rank_score
            FROM notes_fts
            JOIN notes n ON n.note_id = notes_fts.note_id
            WHERE notes_fts MATCH ?
        """
        params: list[Any] = [fts_query]
        if not include_private:
            sql += " AND n.visibility != 'private'"
        sql += " ORDER BY rank_score ASC LIMIT ?"
        params.append(limit)
        rows = self.conn.execute(sql, params).fetchall()
        return [
            {"note_id": r["note_id"], "title": r["title"], "visibility": r["visibility"], "bm25": round(float(r["rank_score"]), 6)}
            for r in rows
        ]

    def search_hybrid_rrf(self, query: str, include_private: bool = False, limit: int = 10, rrf_k: int = 60) -> list[dict[str, Any]]:
        """Fuse SQLite FTS5 BM25 lexical rankings with local vector cosine similarity via Reciprocal Rank Fusion."""
        fts_hits = self.search_fts5(query, include_private=include_private, limit=max(limit * 3, 20))
        q_vec = compute_local_hash_embedding(query, dims=self.embedding_dims)

        sql = "SELECT note_id, title, visibility, embedding_json FROM notes"
        if not include_private:
            sql += " WHERE visibility != 'private'"
        rows = self.conn.execute(sql).fetchall()

        vec_scored: list[tuple[float, str, str, str]] = []
        meta_map: dict[str, tuple[str, str]] = {}
        for r in rows:
            nid = r["note_id"]
            meta_map[nid] = (r["title"], r["visibility"])
            emb = json.loads(r["embedding_json"])
            sim = cosine_similarity(q_vec, emb)
            if sim > 0.0:
                vec_scored.append((sim, nid, r["title"], r["visibility"]))
        vec_scored.sort(key=lambda x: (-x[0], x[1]))

        rrf_scores: dict[str, float] = {}
        for rank, item in enumerate(fts_hits, 1):
            nid = item["note_id"]
            rrf_scores[nid] = rrf_scores.get(nid, 0.0) + 1.0 / (rrf_k + rank)
        for rank, (_, nid, _, _) in enumerate(vec_scored[: max(limit * 3, 20)], 1):
            rrf_scores[nid] = rrf_scores.get(nid, 0.0) + 1.0 / (rrf_k + rank)

        ranked = sorted(rrf_scores.items(), key=lambda x: (-x[1], x[0]))[:limit]
        return [
            {
                "note_id": nid,
                "title": meta_map[nid][0],
                "visibility": meta_map[nid][1],
                "rrf_score": round(score, 6),
            }
            for nid, score in ranked
        ]

    def graph_health_report(self) -> dict[str, Any]:
        """Compute backlinks, dangling/broken wikilinks, orphan notes, and SQLite PRAGMA integrity_check."""
        note_ids = {r["note_id"] for r in self.conn.execute("SELECT note_id FROM notes").fetchall()}
        edges = [(r["src_id"], r["dst_id"]) for r in self.conn.execute("SELECT src_id, dst_id FROM links").fetchall()]
        dangling = sorted((s, d) for s, d in edges if d not in note_ids)
        connected = {s for s, d in edges if d in note_ids} | {d for s, d in edges if d in note_ids}
        orphans = sorted(note_ids - connected)
        broken_pct = (len(dangling) / len(edges) * 100.0) if edges else 0.0
        integrity = self.conn.execute("PRAGMA integrity_check;").fetchone()[0]
        return {
            "total_notes": len(note_ids),
            "total_links": len(edges),
            "dangling_links": dangling,
            "broken_link_pct": round(broken_pct, 2),
            "orphan_notes": orphans,
            "integrity_check": integrity,
        }


def resolve_vector_clock_sync(
    local_clock: dict[str, int],
    remote_clock: dict[str, int],
    local_sha: str,
    remote_sha: str,
) -> dict[str, Any]:
    """Deterministic causal sync comparator preventing silent note overwrites across devices."""
    if local_sha == remote_sha:
        return {"status": "identical", "action": "noop", "conflict": False}
    keys = set(local_clock) | set(remote_clock)
    local_ge = all(local_clock.get(k, 0) >= remote_clock.get(k, 0) for k in keys)
    remote_ge = all(remote_clock.get(k, 0) >= local_clock.get(k, 0) for k in keys)
    if local_ge and not remote_ge:
        return {"status": "local_ahead", "action": "push_local", "conflict": False}
    if remote_ge and not local_ge:
        return {"status": "remote_ahead", "action": "pull_remote", "conflict": False}
    return {"status": "concurrent_edit", "action": "create_conflict_copy", "conflict": True}
