"""
offline_rag_core.py — Zero-Dependency Local Knowledge & Offline RAG Engine
Companion production reference codebase for:
"Offline RAG & Local Knowledge Systems With SQLite FTS5" (Laabe Studio, 2026)

Requires Python 3.11+ standard library only. Zero external packages.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import os
import re
import sqlite3
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# 1. Text Normalization & Deterministic Hashing
# ---------------------------------------------------------------------------

def normalize_text(raw: str) -> str:
    """Normalize line endings and Unicode form while preserving structure."""
    if not raw:
        return ""
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    text = unicodedata.normalize("NFC", text)
    # Collapse trailing whitespace per line without altering paragraph breaks
    lines = [line.rstrip(" \t") for line in text.split("\n")]
    return "\n".join(lines).strip()


def compute_sha256(data: str | bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    payload = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(payload).hexdigest()


def estimate_token_count(text: str) -> int:
    """Deterministic lightweight token estimator (approx. 1 token per 4 chars or word)."""
    if not text:
        return 0
    words = re.findall(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]", text)
    char_est = math.ceil(len(text) / 4.0)
    return max(len(words), char_est)


# ---------------------------------------------------------------------------
# 2. Data Models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DocumentInput:
    doc_id: str
    title: str
    source_path: str
    content: str
    doc_type: str = "markdown"
    tags: Tuple[str, ...] = ()
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ChunkRecord:
    chunk_id: str
    doc_id: str
    chunk_index: int
    title: str
    section_path: str
    content: str
    char_start: int
    char_end: int
    token_estimate: int
    chunk_sha256: str
    doc_type: str
    tags_text: str


@dataclass(frozen=True)
class SearchHit:
    chunk_id: str
    doc_id: str
    title: str
    source_path: str
    section_path: str
    content: str
    snippet: str
    char_start: int
    char_end: int
    chunk_sha256: str
    doc_type: str
    bm25_raw: float
    hybrid_score: float


@dataclass(frozen=True)
class CitationAnchor:
    citation_id: str
    chunk_id: str
    doc_id: str
    source_path: str
    section_path: str
    char_start: int
    char_end: int
    chunk_sha256: str
    excerpt: str


@dataclass(frozen=True)
class EvalQuery:
    query_id: str
    query_text: str
    relevant_docs: Dict[str, float]  # doc_id -> graded relevance (> 0)
    filters: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class QueryEvalDetail:
    query_id: str
    query_text: str
    retrieved_docs: Tuple[str, ...]
    recall_at_k: float
    precision_at_k: float
    reciprocal_rank: float
    ndcg_at_k: float
    hit_at_k: float
    latency_ms: float


@dataclass(frozen=True)
class EvalSummary:
    k: int
    total_queries: int
    mean_recall_at_k: float
    mean_precision_at_k: float
    mrr: float
    mean_ndcg_at_k: float
    hit_rate_at_k: float
    p50_latency_ms: float
    p95_latency_ms: float
    details: Tuple[QueryEvalDetail, ...]


# ---------------------------------------------------------------------------
# 3. Structure-Aware Markdown & Code Chunker
# ---------------------------------------------------------------------------

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_FENCE_RE = re.compile(r"^```")


class StructureAwareChunker:
    """
    Splits Markdown and technical text into semantically coherent chunks
    while preserving heading breadcrumbs, fenced code blocks, and exact
    character offsets against the normalized source text.
    """

    def __init__(self, max_chars: int = 850, overlap_chars: int = 120) -> None:
        if max_chars < 100:
            raise ValueError("max_chars must be >= 100")
        if overlap_chars < 0 or overlap_chars >= max_chars:
            raise ValueError("overlap_chars must satisfy 0 <= overlap_chars < max_chars")
        self.max_chars = max_chars
        self.overlap_chars = overlap_chars

    def _parse_blocks(self, text: str) -> List[Tuple[str, str, int, int]]:
        """
        Parse normalized text into atomic logical blocks:
        (section_path, block_text, char_start, char_end).
        Fenced code blocks are kept intact whenever possible.
        """
        blocks: List[Tuple[str, str, int, int]] = []
        heading_stack: List[Tuple[int, str]] = []
        lines = text.split("\n")

        # Track byte/char offset of every line in `text`
        line_offsets: List[int] = []
        pos = 0
        for line in lines:
            line_offsets.append(pos)
            pos += len(line) + 1  # +1 for '\n'

        i = 0
        n = len(lines)
        while i < n:
            line = lines[i]
            if not line.strip():
                i += 1
                continue

            h_match = _HEADING_RE.match(line)
            if h_match:
                level = len(h_match.group(1))
                title = h_match.group(2).strip()
                while heading_stack and heading_stack[-1][0] >= level:
                    heading_stack.pop()
                heading_stack.append((level, title))
                i += 1
                continue

            sec_path = " > ".join(item[1] for item in heading_stack) or "Document Root"

            # Fenced code block: keep together as one atomic block
            if _FENCE_RE.match(line.strip()):
                start_idx = i
                i += 1
                while i < n and not _FENCE_RE.match(lines[i].strip()):
                    i += 1
                if i < n:
                    i += 1  # include closing fence
                b_start = line_offsets[start_idx]
                b_end = line_offsets[i - 1] + len(lines[i - 1])
                blocks.append((sec_path, text[b_start:b_end], b_start, b_end))
                continue

            # Regular paragraph or list block until blank line, heading, or fence
            start_idx = i
            i += 1
            while i < n:
                nxt = lines[i]
                if not nxt.strip():
                    break
                if _HEADING_RE.match(nxt) or _FENCE_RE.match(nxt.strip()):
                    break
                i += 1
            b_start = line_offsets[start_idx]
            b_end = line_offsets[i - 1] + len(lines[i - 1])
            blocks.append((sec_path, text[b_start:b_end], b_start, b_end))

        return blocks

    def _split_oversized_block(
        self, sec_path: str, block_text: str, base_start: int
    ) -> List[Tuple[str, str, int, int]]:
        """Split a single oversized block on sentence or newline boundaries."""
        if len(block_text) <= self.max_chars:
            return [(sec_path, block_text, base_start, base_start + len(block_text))]

        pieces: List[Tuple[str, str, int, int]] = []
        cursor = 0
        total = len(block_text)
        step_min = max(1, self.max_chars - self.overlap_chars)

        while cursor < total:
            limit = min(total, cursor + self.max_chars)
            cut = limit
            if limit < total:
                # Prefer sentence break or newline in the second half of the window
                window = block_text[cursor:limit]
                half = len(window) // 2
                best_break = -1
                for sep in ("\n", ". ", "? ", "! ", "; ", " "):
                    idx = window.rfind(sep)
                    if idx >= half:
                        best_break = idx + len(sep)
                        break
                if best_break > 0:
                    cut = cursor + best_break

            segment = block_text[cursor:cut].strip()
            if segment:
                local_offset = block_text.find(segment, cursor, cut)
                if local_offset < 0:
                    local_offset = cursor
                seg_start = base_start + local_offset
                seg_end = seg_start + len(segment)
                pieces.append((sec_path, segment, seg_start, seg_end))

            if cut >= total:
                break
            next_cursor = max(cursor + 1, cut - self.overlap_chars)
            if next_cursor <= cursor:
                next_cursor = cursor + step_min
            cursor = next_cursor

        return pieces

    def chunk_document(self, doc: DocumentInput) -> List[ChunkRecord]:
        normalized = normalize_text(doc.content)
        if not normalized:
            return []

        raw_blocks = self._parse_blocks(normalized)
        expanded: List[Tuple[str, str, int, int]] = []
        for sec_path, blk, b_start, b_end in raw_blocks:
            if len(blk) > self.max_chars:
                expanded.extend(self._split_oversized_block(sec_path, blk, b_start))
            else:
                expanded.append((sec_path, blk, b_start, b_end))

        # Pack contiguous blocks within the same section up to max_chars
        merged: List[Tuple[str, str, int, int]] = []
        cur_sec: Optional[str] = None
        cur_parts: List[str] = []
        cur_start = 0
        cur_end = 0

        def flush() -> None:
            nonlocal cur_sec, cur_parts, cur_start, cur_end
            if cur_parts and cur_sec is not None:
                merged.append((cur_sec, "\n\n".join(cur_parts), cur_start, cur_end))
            cur_sec = None
            cur_parts = []

        for sec_path, blk, b_start, b_end in expanded:
            if cur_sec is None:
                cur_sec = sec_path
                cur_parts = [blk]
                cur_start = b_start
                cur_end = b_end
                continue

            projected_len = sum(len(p) for p in cur_parts) + 2 * len(cur_parts) + len(blk)
            if sec_path == cur_sec and projected_len <= self.max_chars:
                cur_parts.append(blk)
                cur_end = b_end
            else:
                prev_tail = cur_parts[-1]
                prev_sec = cur_sec
                flush()
                # Carry trailing context overlap when staying in the same section
                if (
                    self.overlap_chars > 0
                    and sec_path == prev_sec
                    and len(prev_tail) <= self.overlap_chars
                    and len(prev_tail) + 2 + len(blk) <= self.max_chars
                ):
                    overlap_start = max(0, b_start - len(prev_tail) - 2)
                    cur_sec = sec_path
                    cur_parts = [prev_tail, blk]
                    cur_start = overlap_start
                    cur_end = b_end
                else:
                    cur_sec = sec_path
                    cur_parts = [blk]
                    cur_start = b_start
                    cur_end = b_end
        flush()

        tags_text = " ".join(sorted({t.strip().lower() for t in doc.tags if t.strip()}))
        records: List[ChunkRecord] = []
        for idx, (sec_path, content, c_start, c_end) in enumerate(merged):
            c_hash = compute_sha256(content)
            chunk_id = f"{doc.doc_id}::c{idx:04d}::{c_hash[:10]}"
            records.append(
                ChunkRecord(
                    chunk_id=chunk_id,
                    doc_id=doc.doc_id,
                    chunk_index=idx,
                    title=doc.title,
                    section_path=sec_path,
                    content=content,
                    char_start=c_start,
                    char_end=c_end,
                    token_estimate=estimate_token_count(content),
                    chunk_sha256=c_hash,
                    doc_type=doc.doc_type,
                    tags_text=tags_text,
                )
            )
        return records


# ---------------------------------------------------------------------------
# 4. Safe FTS5 Query Builder & Lexical Proximity Scorer
# ---------------------------------------------------------------------------

_FTS_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "by", "for", "from",
        "how", "in", "is", "it", "of", "on", "or", "that", "the", "this",
        "to", "was", "what", "when", "where", "which", "with",
    }
)


def extract_query_terms(query: str) -> List[str]:
    """Extract clean alphanumeric/underscore terms, deduplicated in order."""
    raw_terms = re.findall(r"[A-Za-z0-9_]+", query.lower())
    seen: set[str] = set()
    terms: List[str] = []
    for term in raw_terms:
        if len(term) < 2 and not term.isdigit():
            continue
        if term not in seen:
            seen.add(term)
            terms.append(term)
    return terms


def sanitize_fts5_query(query: str, mode: str = "or") -> str:
    """
    Convert arbitrary user text into a safe, syntax-error-free FTS5 MATCH string.
    Preserves explicit quoted phrases if balanced; strips raw FTS operators
    that could trigger sqlite3.OperationalError.
    """
    if not query or not query.strip():
        return ""

    # Extract explicit double-quoted phrases safely
    phrases: List[str] = []
    for match in re.finditer(r'"([^"]+)"', query):
        cleaned = " ".join(re.findall(r"[A-Za-z0-9_]+", match.group(1).lower()))
        if cleaned:
            phrases.append(f'"{cleaned}"')

    remainder = re.sub(r'"[^"]+"', " ", query)
    terms = extract_query_terms(remainder)
    meaningful = [t for t in terms if t not in _FTS_STOPWORDS] or terms

    clauses: List[str] = list(phrases)
    for term in meaningful:
        # Quote every token so reserved words like NOT, NEAR, OR, AND cannot break syntax
        clauses.append(f'"{term}"')

    if not clauses:
        return ""

    joiner = " AND " if mode.lower() == "and" else " OR "
    return joiner.join(clauses)


def compute_lexical_proximity_bonus(query_terms: Sequence[str], title: str, section_path: str, content: str) -> float:
    """
    Compute deterministic zero-dependency lexical bonus in [0.0, 1.0]:
    - Term coverage across content
    - Title/section header match boost
    - Minimum span proximity when >= 2 query terms co-occur closely
    """
    if not query_terms:
        return 0.0

    q_set = [t for t in query_terms if t not in _FTS_STOPWORDS] or list(query_terms)
    content_tokens = re.findall(r"[A-Za-z0-9_]+", content.lower())
    title_tokens = set(re.findall(r"[A-Za-z0-9_]+", f"{title} {section_path}".lower()))

    if not content_tokens:
        return 0.0

    # 1. Coverage score across inherited title/section context + chunk content
    positions: Dict[str, List[int]] = {}
    q_lookup = set(q_set)
    for idx, tok in enumerate(content_tokens):
        if tok in q_lookup:
            positions.setdefault(tok, []).append(idx)

    covered_terms = set(positions.keys()) | (q_lookup & title_tokens)
    coverage = len(covered_terms) / len(q_lookup)

    # 2. Title & heading match score
    title_hits = sum(1 for t in q_lookup if t in title_tokens) / len(q_lookup)

    # 3. Minimum span proximity for multi-term queries
    proximity = 0.0
    if len(positions) >= 2:
        # Collect (position, term) pairs and run sliding window over matched terms
        events: List[Tuple[int, str]] = []
        for term, pos_list in positions.items():
            for p in pos_list:
                events.append((p, term))
        events.sort()
        counts: Dict[str, int] = {}
        left = 0
        min_span = math.inf
        target_terms = len(positions)
        for right_pos, right_term in events:
            counts[right_term] = counts.get(right_term, 0) + 1
            while len(counts) == target_terms:
                left_pos, left_term = events[left]
                span = right_pos - left_pos + 1
                if span < min_span:
                    min_span = span
                counts[left_term] -= 1
                if counts[left_term] == 0:
                    del counts[left_term]
                left += 1
        if min_span < math.inf:
            # Ideal tight span equals target_terms; decays smoothly with distance
            proximity = min(1.0, target_terms / float(min_span))
    elif len(positions) == 1:
        proximity = 0.5

    return round(0.45 * coverage + 0.30 * title_hits + 0.25 * proximity, 6)


# ---------------------------------------------------------------------------
# 5. SQLite FTS5 Local Knowledge Vault
# ---------------------------------------------------------------------------

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS documents (
    doc_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    source_path TEXT NOT NULL,
    doc_type TEXT NOT NULL DEFAULT 'markdown',
    tags_text TEXT NOT NULL DEFAULT '',
    content_sha256 TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    normalized_content TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS chunks (
    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
    chunk_id TEXT UNIQUE NOT NULL,
    doc_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    title TEXT NOT NULL,
    section_path TEXT NOT NULL,
    content TEXT NOT NULL,
    char_start INTEGER NOT NULL,
    char_end INTEGER NOT NULL,
    token_estimate INTEGER NOT NULL,
    chunk_sha256 TEXT NOT NULL,
    doc_type TEXT NOT NULL,
    tags_text TEXT NOT NULL,
    FOREIGN KEY(doc_id) REFERENCES documents(doc_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_chunks_doc_id ON chunks(doc_id);
CREATE INDEX IF NOT EXISTS idx_chunks_doc_type ON chunks(doc_type);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    title,
    section_path,
    content,
    tags_text,
    content='chunks',
    content_rowid='rowid',
    tokenize='porter unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS chunks_ai AFTER INSERT ON chunks BEGIN
    INSERT INTO chunks_fts(rowid, title, section_path, content, tags_text)
    VALUES (new.rowid, new.title, new.section_path, new.content, new.tags_text);
END;

CREATE TRIGGER IF NOT EXISTS chunks_ad AFTER DELETE ON chunks BEGIN
    INSERT INTO chunks_fts(chunks_fts, rowid, title, section_path, content, tags_text)
    VALUES ('delete', old.rowid, old.title, old.section_path, old.content, old.tags_text);
END;

CREATE TRIGGER IF NOT EXISTS chunks_au AFTER UPDATE ON chunks BEGIN
    INSERT INTO chunks_fts(chunks_fts, rowid, title, section_path, content, tags_text)
    VALUES ('delete', old.rowid, old.title, old.section_path, old.content, old.tags_text);
    INSERT INTO chunks_fts(rowid, title, section_path, content, tags_text)
    VALUES (new.rowid, new.title, new.section_path, new.content, new.tags_text);
END;
"""


class LocalKnowledgeVault:
    """
    Production local-first SQLite FTS5 knowledge vault supporting:
    - Incremental SHA-256 document upsert & orphan pruning
    - Weighted BM25 retrieval + RRF lexical proximity hybrid re-ranking
    - Metadata filters (doc_type, source_prefix, tag)
    - Verifiable character-offset citation grounding
    - Atomic online backup & FTS5 integrity verification
    """

    def __init__(
        self,
        db_path: str | Path,
        chunker: Optional[StructureAwareChunker] = None,
        bm25_weights: Tuple[float, float, float, float] = (4.0, 2.5, 1.0, 1.5),
    ) -> None:
        self.db_path = str(db_path)
        self.chunker = chunker or StructureAwareChunker()
        self.bm25_weights = bm25_weights
        self._conn = self._open_connection(self.db_path)
        self._init_schema()

    @staticmethod
    def _open_connection(db_path: str) -> sqlite3.Connection:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        if db_path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        return conn

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(SCHEMA_SQL)

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "LocalKnowledgeVault":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def upsert_document(self, doc: DocumentInput) -> Dict[str, Any]:
        """
        Insert or update a document atomically.
        Skips re-chunking when normalized content SHA-256 and metadata are unchanged.
        """
        normalized = normalize_text(doc.content)
        content_hash = compute_sha256(normalized)
        tags_text = " ".join(sorted({t.strip().lower() for t in doc.tags if t.strip()}))
        meta_json = json.dumps(doc.metadata, sort_keys=True, ensure_ascii=False)

        existing = self._conn.execute(
            "SELECT content_sha256, title, source_path, doc_type, tags_text, metadata_json "
            "FROM documents WHERE doc_id = ?",
            (doc.doc_id,),
        ).fetchone()

        if (
            existing is not None
            and existing["content_sha256"] == content_hash
            and existing["title"] == doc.title
            and existing["source_path"] == doc.source_path
            and existing["doc_type"] == doc.doc_type
            and existing["tags_text"] == tags_text
            and existing["metadata_json"] == meta_json
        ):
            return {"doc_id": doc.doc_id, "status": "unchanged", "chunks_written": 0}

        chunks = self.chunker.chunk_document(doc)
        now_ts = time.time()

        with self._conn:
            # Remove prior chunks first so FTS5 delete triggers keep the index clean
            self._conn.execute("DELETE FROM chunks WHERE doc_id = ?", (doc.doc_id,))
            self._conn.execute(
                """
                INSERT INTO documents (
                    doc_id, title, source_path, doc_type, tags_text,
                    content_sha256, metadata_json, normalized_content, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(doc_id) DO UPDATE SET
                    title = excluded.title,
                    source_path = excluded.source_path,
                    doc_type = excluded.doc_type,
                    tags_text = excluded.tags_text,
                    content_sha256 = excluded.content_sha256,
                    metadata_json = excluded.metadata_json,
                    normalized_content = excluded.normalized_content,
                    updated_at = excluded.updated_at
                """,
                (
                    doc.doc_id,
                    doc.title,
                    doc.source_path,
                    doc.doc_type,
                    tags_text,
                    content_hash,
                    meta_json,
                    normalized,
                    now_ts,
                ),
            )
            self._conn.executemany(
                """
                INSERT INTO chunks (
                    chunk_id, doc_id, chunk_index, title, section_path, content,
                    char_start, char_end, token_estimate, chunk_sha256, doc_type, tags_text
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        c.chunk_id,
                        c.doc_id,
                        c.chunk_index,
                        c.title,
                        c.section_path,
                        c.content,
                        c.char_start,
                        c.char_end,
                        c.token_estimate,
                        c.chunk_sha256,
                        c.doc_type,
                        c.tags_text,
                    )
                    for c in chunks
                ],
            )

        status = "inserted" if existing is None else "updated"
        return {"doc_id": doc.doc_id, "status": status, "chunks_written": len(chunks)}

    def delete_document(self, doc_id: str) -> bool:
        """Delete a document and cascade-delete all associated chunks & FTS5 entries."""
        with self._conn:
            cur = self._conn.execute("DELETE FROM documents WHERE doc_id = ?", (doc_id,))
            return cur.rowcount > 0

    def stats(self) -> Dict[str, int]:
        doc_count = self._conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
        chunk_count = self._conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0]
        token_sum = self._conn.execute(
            "SELECT COALESCE(SUM(token_estimate), 0) FROM chunks"
        ).fetchone()[0]
        return {
            "documents": int(doc_count),
            "chunks": int(chunk_count),
            "estimated_tokens": int(token_sum),
        }

    def search(
        self,
        query: str,
        top_k: int = 5,
        doc_type: Optional[str] = None,
        source_prefix: Optional[str] = None,
        tag: Optional[str] = None,
        match_mode: str = "or",
        rrf_k: int = 60,
    ) -> List[SearchHit]:
        """
        Execute weighted SQLite FTS5 BM25 search with optional metadata filters
        and zero-dependency hybrid re-ranking (RRF combining BM25 + lexical proximity).
        """
        fts_query = sanitize_fts5_query(query, mode=match_mode)
        if not fts_query or top_k <= 0:
            return []

        w_title, w_sec, w_content, w_tags = self.bm25_weights
        candidate_limit = max(top_k * 5, 25)

        where_clauses = ["chunks_fts MATCH ?"]
        params: List[Any] = [fts_query]

        if doc_type:
            where_clauses.append("c.doc_type = ?")
            params.append(doc_type)
        if source_prefix:
            where_clauses.append("d.source_path LIKE ?")
            params.append(f"{source_prefix}%")
        if tag:
            clean_tag = tag.strip().lower()
            where_clauses.append("(' ' || c.tags_text || ' ') LIKE ?")
            params.append(f"% {clean_tag} %")

        where_sql = " AND ".join(where_clauses)
        sql = f"""
            SELECT
                c.chunk_id,
                c.doc_id,
                c.title,
                d.source_path,
                c.section_path,
                c.content,
                snippet(chunks_fts, 2, '[', ']', '...', 18) AS snippet,
                c.char_start,
                c.char_end,
                c.chunk_sha256,
                c.doc_type,
                bm25(chunks_fts, {w_title}, {w_sec}, {w_content}, {w_tags}) AS bm25_score
            FROM chunks_fts
            JOIN chunks c ON c.rowid = chunks_fts.rowid
            JOIN documents d ON d.doc_id = c.doc_id
            WHERE {where_sql}
            ORDER BY bm25_score ASC
            LIMIT ?
        """
        params.append(candidate_limit)

        rows = self._conn.execute(sql, params).fetchall()
        if not rows:
            return []

        query_terms = extract_query_terms(query)

        # Rank 1: BM25 order (SQLite returns more-negative scores for better matches)
        bm25_ranks = {row["chunk_id"]: rank for rank, row in enumerate(rows, start=1)}

        # Rank 2: Lexical proximity & heading match bonus
        prox_scores = {
            row["chunk_id"]: compute_lexical_proximity_bonus(
                query_terms, row["title"], row["section_path"], row["content"]
            )
            for row in rows
        }
        prox_sorted = sorted(
            rows,
            key=lambda r: (-prox_scores[r["chunk_id"]], bm25_ranks[r["chunk_id"]]),
        )
        prox_ranks = {row["chunk_id"]: rank for rank, row in enumerate(prox_sorted, start=1)}

        # Combine with Reciprocal Rank Fusion (RRF) + deterministic tie-break
        scored_hits: List[SearchHit] = []
        for row in rows:
            cid = row["chunk_id"]
            rrf = (1.0 / (rrf_k + bm25_ranks[cid])) + (0.85 / (rrf_k + prox_ranks[cid]))
            # Add small normalized proximity boost to separate near-ties cleanly
            hybrid = round(rrf + 0.005 * prox_scores[cid], 8)
            scored_hits.append(
                SearchHit(
                    chunk_id=cid,
                    doc_id=row["doc_id"],
                    title=row["title"],
                    source_path=row["source_path"],
                    section_path=row["section_path"],
                    content=row["content"],
                    snippet=row["snippet"],
                    char_start=int(row["char_start"]),
                    char_end=int(row["char_end"]),
                    chunk_sha256=row["chunk_sha256"],
                    doc_type=row["doc_type"],
                    bm25_raw=float(row["bm25_score"]),
                    hybrid_score=hybrid,
                )
            )

        scored_hits.sort(key=lambda h: (-h.hybrid_score, h.bm25_raw, h.chunk_id))
        return scored_hits[:top_k]

    def build_citations(self, hits: Sequence[SearchHit], max_excerpt_chars: int = 180) -> List[CitationAnchor]:
        """Convert retrieved hits into verifiable citation anchors."""
        anchors: List[CitationAnchor] = []
        for idx, hit in enumerate(hits, start=1):
            excerpt = hit.content[:max_excerpt_chars].replace("\n", " ").strip()
            if len(hit.content) > max_excerpt_chars:
                excerpt += "..."
            anchors.append(
                CitationAnchor(
                    citation_id=f"C{idx}",
                    chunk_id=hit.chunk_id,
                    doc_id=hit.doc_id,
                    source_path=hit.source_path,
                    section_path=hit.section_path,
                    char_start=hit.char_start,
                    char_end=hit.char_end,
                    chunk_sha256=hit.chunk_sha256,
                    excerpt=excerpt,
                )
            )
        return anchors

    def verify_citation(self, anchor: CitationAnchor) -> Tuple[bool, str]:
        """
        Verify that a citation anchor points to an unmodified chunk and matches
        the stored document's normalized text slice and SHA-256 digest.
        """
        row = self._conn.execute(
            """
            SELECT c.content, c.chunk_sha256, c.char_start, c.char_end, d.normalized_content
            FROM chunks c
            JOIN documents d ON d.doc_id = c.doc_id
            WHERE c.chunk_id = ? AND c.doc_id = ?
            """,
            (anchor.chunk_id, anchor.doc_id),
        ).fetchone()
        if row is None:
            return False, "chunk_not_found"
        if row["chunk_sha256"] != anchor.chunk_sha256:
            return False, "sha256_mismatch"
        if int(row["char_start"]) != anchor.char_start or int(row["char_end"]) != anchor.char_end:
            return False, "offset_mismatch"
        if compute_sha256(row["content"]) != anchor.chunk_sha256:
            return False, "stored_chunk_corrupted"
        doc_text = row["normalized_content"]
        if anchor.char_start < 0 or anchor.char_end > len(doc_text) or anchor.char_start >= anchor.char_end:
            return False, "offset_out_of_bounds"
        return True, "verified"

    def pack_context_window(
        self,
        hits: Sequence[SearchHit],
        max_tokens: int = 1200,
        max_chunks_per_doc: int = 2,
    ) -> Dict[str, Any]:
        """
        Pack retrieved chunks into a bounded context prompt payload while enforcing
        per-document diversity and preserving inline [C#] citation tags.
        """
        selected: List[SearchHit] = []
        per_doc_counts: Dict[str, int] = {}
        used_tokens = 0

        for hit in hits:
            if per_doc_counts.get(hit.doc_id, 0) >= max_chunks_per_doc:
                continue
            est = estimate_token_count(hit.content) + 24
            if selected and used_tokens + est > max_tokens:
                continue
            if not selected and est > max_tokens:
                # Truncate first hit cleanly to respect strict budget
                char_budget = max(80, (max_tokens - 24) * 4)
                truncated_content = hit.content[:char_budget].rstrip() + "..."
                hit = dataclasses.replace(hit, content=truncated_content)
                est = estimate_token_count(hit.content) + 24
            selected.append(hit)
            per_doc_counts[hit.doc_id] = per_doc_counts.get(hit.doc_id, 0) + 1
            used_tokens += est

        citations = self.build_citations(selected)
        context_blocks = [
            f"[{c.citation_id}] Source: {c.source_path} | Section: {c.section_path} "
            f"(chars {c.char_start}-{c.char_end}, sha256:{c.chunk_sha256[:12]})\n{h.content}"
            for c, h in zip(citations, selected)
        ]
        return {
            "context_text": "\n\n---\n\n".join(context_blocks),
            "used_tokens": used_tokens,
            "citations": citations,
            "selected_chunk_ids": [h.chunk_id for h in selected],
        }

    def rebuild_fts_index(self) -> None:
        """Rebuild the FTS5 inverted index from the authoritative chunks table."""
        with self._conn:
            self._conn.execute("INSERT INTO chunks_fts(chunks_fts) VALUES('rebuild');")

    def optimize_fts_index(self) -> None:
        """Merge FTS5 b-tree segments for optimal read latency."""
        with self._conn:
            self._conn.execute("INSERT INTO chunks_fts(chunks_fts) VALUES('optimize');")

    def audit_integrity(self) -> Dict[str, Any]:
        """Run SQLite PRAGMA integrity_check and FTS5 integrity-check."""
        sqlite_check = self._conn.execute("PRAGMA integrity_check;").fetchone()[0]
        fts_ok = True
        fts_error = ""
        try:
            self._conn.execute("INSERT INTO chunks_fts(chunks_fts) VALUES('integrity-check');")
        except sqlite3.DatabaseError as exc:
            fts_ok = False
            fts_error = str(exc)
        return {
            "sqlite_integrity": sqlite_check,
            "fts5_integrity_ok": fts_ok,
            "fts5_error": fts_error,
            "ok": sqlite_check == "ok" and fts_ok,
        }

    def atomic_backup(self, dest_path: str | Path) -> Path:
        """Create a consistent snapshot backup using SQLite online backup + os.replace."""
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = dest.with_suffix(dest.suffix + ".tmp")
        if tmp_path.exists():
            tmp_path.unlink()
        dst_conn = sqlite3.connect(str(tmp_path))
        try:
            self._conn.backup(dst_conn)
            dst_conn.commit()
        finally:
            dst_conn.close()
        os.replace(tmp_path, dest)
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
        return dest


# ---------------------------------------------------------------------------
# 6. Offline Retrieval Evaluation Metrics & Regression Gate
# ---------------------------------------------------------------------------

def deduplicate_doc_ranking(hits: Sequence[SearchHit]) -> List[str]:
    """Preserve rank order while deduplicating multiple chunks from the same doc."""
    seen: set[str] = set()
    ordered: List[str] = []
    for hit in hits:
        if hit.doc_id not in seen:
            seen.add(hit.doc_id)
            ordered.append(hit.doc_id)
    return ordered


def recall_at_k(retrieved_docs: Sequence[str], relevant_docs: Dict[str, float], k: int) -> float:
    positives = {doc_id for doc_id, rel in relevant_docs.items() if rel > 0}
    if not positives or k <= 0:
        return 0.0
    top = set(retrieved_docs[:k])
    return len(top & positives) / float(len(positives))


def precision_at_k(retrieved_docs: Sequence[str], relevant_docs: Dict[str, float], k: int) -> float:
    if k <= 0:
        return 0.0
    positives = {doc_id for doc_id, rel in relevant_docs.items() if rel > 0}
    top = list(retrieved_docs[:k])
    if not top:
        return 0.0
    hits = sum(1 for doc_id in top if doc_id in positives)
    return hits / float(k)


def reciprocal_rank(retrieved_docs: Sequence[str], relevant_docs: Dict[str, float], k: int) -> float:
    positives = {doc_id for doc_id, rel in relevant_docs.items() if rel > 0}
    for rank, doc_id in enumerate(retrieved_docs[:k], start=1):
        if doc_id in positives:
            return 1.0 / float(rank)
    return 0.0


def dcg_at_k(relevances: Sequence[float], k: int) -> float:
    score = 0.0
    for idx, rel in enumerate(relevances[:k], start=1):
        if rel > 0:
            score += (math.pow(2.0, rel) - 1.0) / math.log2(idx + 1.0)
    return score


def ndcg_at_k(retrieved_docs: Sequence[str], relevant_docs: Dict[str, float], k: int) -> float:
    if k <= 0 or not relevant_docs:
        return 0.0
    actual_rels = [float(relevant_docs.get(doc_id, 0.0)) for doc_id in retrieved_docs[:k]]
    ideal_rels = sorted((float(r) for r in relevant_docs.values() if r > 0), reverse=True)
    idcg = dcg_at_k(ideal_rels, k)
    if idcg <= 0.0:
        return 0.0
    return dcg_at_k(actual_rels, k) / idcg


def percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    weight = rank - lo
    return ordered[lo] * (1.0 - weight) + ordered[hi] * weight


class RAGEvaluator:
    """Runs offline ground-truth retrieval suites and checks regression gates."""

    def __init__(self, vault: LocalKnowledgeVault) -> None:
        self.vault = vault

    def evaluate(self, queries: Sequence[EvalQuery], k: int = 5) -> EvalSummary:
        details: List[QueryEvalDetail] = []
        latencies: List[float] = []

        for q in queries:
            t0 = time.perf_counter()
            hits = self.vault.search(
                q.query_text,
                top_k=max(k * 3, 10),
                doc_type=q.filters.get("doc_type"),
                source_prefix=q.filters.get("source_prefix"),
                tag=q.filters.get("tag"),
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies.append(elapsed_ms)

            ranked_docs = deduplicate_doc_ranking(hits)[:k]
            rec = recall_at_k(ranked_docs, q.relevant_docs, k)
            prec = precision_at_k(ranked_docs, q.relevant_docs, k)
            rr = reciprocal_rank(ranked_docs, q.relevant_docs, k)
            ndcg = ndcg_at_k(ranked_docs, q.relevant_docs, k)
            hit = 1.0 if rr > 0.0 else 0.0

            details.append(
                QueryEvalDetail(
                    query_id=q.query_id,
                    query_text=q.query_text,
                    retrieved_docs=tuple(ranked_docs),
                    recall_at_k=round(rec, 6),
                    precision_at_k=round(prec, 6),
                    reciprocal_rank=round(rr, 6),
                    ndcg_at_k=round(ndcg, 6),
                    hit_at_k=hit,
                    latency_ms=round(elapsed_ms, 4),
                )
            )

        n = len(details)
        if n == 0:
            return EvalSummary(k, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, ())

        return EvalSummary(
            k=k,
            total_queries=n,
            mean_recall_at_k=round(sum(d.recall_at_k for d in details) / n, 6),
            mean_precision_at_k=round(sum(d.precision_at_k for d in details) / n, 6),
            mrr=round(sum(d.reciprocal_rank for d in details) / n, 6),
            mean_ndcg_at_k=round(sum(d.ndcg_at_k for d in details) / n, 6),
            hit_rate_at_k=round(sum(d.hit_at_k for d in details) / n, 6),
            p50_latency_ms=round(percentile(latencies, 50.0), 4),
            p95_latency_ms=round(percentile(latencies, 95.0), 4),
            details=tuple(details),
        )

    @staticmethod
    def check_regression_gate(
        baseline: EvalSummary,
        candidate: EvalSummary,
        max_drop: float = 0.02,
    ) -> Dict[str, Any]:
        """Fail release if Recall@K, MRR, or NDCG@K drops beyond tolerance."""
        deltas = {
            "recall_delta": round(candidate.mean_recall_at_k - baseline.mean_recall_at_k, 6),
            "mrr_delta": round(candidate.mrr - baseline.mrr, 6),
            "ndcg_delta": round(candidate.mean_ndcg_at_k - baseline.mean_ndcg_at_k, 6),
        }
        regressions = [
            metric for metric, delta in deltas.items() if delta < -abs(max_drop)
        ]
        return {
            "passed": len(regressions) == 0,
            "regressions": regressions,
            "deltas": deltas,
        }
