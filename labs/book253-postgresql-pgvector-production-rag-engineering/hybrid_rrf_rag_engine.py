#!/usr/bin/env python3
"""
Book253 Module 2 — Hybrid Vector + Lexical BM25 + RRF RAG Retrieval & Evaluation Engine.
Zero-dependency Python 3.11+ engine aligned with PostgreSQL pgvector + tsvector semantics:
  - Vector math: L2 distance, Cosine distance, Negative Inner Product, L2 normalization
  - Binary quantization (1-bit Hamming distance) + two-stage full-precision rescoring
  - BM25 lexical scoring with stopword filtering & IDF weighting
  - Reciprocal Rank Fusion (RRF) + Convex Fusion with strict tenant isolation & recency decay
  - Heading-aware overlapping document chunker with SHA-256 content-hash deduplication
  - Offline retrieval evaluator: Recall@K, Precision@K, MRR@K, NDCG@K
"""
from __future__ import annotations

import dataclasses
import hashlib
import math
import re
from typing import Any, Sequence

STOPWORDS = frozenset({
    "a", "an", "the", "and", "or", "but", "in", "on", "at", "to", "for", "of",
    "with", "by", "from", "is", "are", "was", "were", "be", "been", "this", "that", "it", "as",
})
TOKEN_RE = re.compile(r"[a-z0-9_]+")


def l2_norm(v: Sequence[float]) -> float:
    return math.sqrt(sum(x * x for x in v))


def normalize_l2(v: Sequence[float]) -> list[float]:
    if not v:
        raise ValueError("Vector cannot be empty")
    n = l2_norm(v)
    if n == 0.0:
        raise ValueError("Zero vector cannot be L2-normalized")
    return [x / n for x in v]


def _check_dims(a: Sequence[float], b: Sequence[float]) -> None:
    if not a or len(a) != len(b):
        raise ValueError(f"Vector dimension mismatch: {len(a)} vs {len(b)}")


def l2_distance(a: Sequence[float], b: Sequence[float]) -> float:
    _check_dims(a, b)
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def cosine_distance(a: Sequence[float], b: Sequence[float]) -> float:
    _check_dims(a, b)
    na, nb = l2_norm(a), l2_norm(b)
    if na == 0.0 or nb == 0.0:
        raise ValueError("Cosine distance undefined for zero vector")
    dot = sum(x * y for x, y in zip(a, b))
    sim = max(-1.0, min(1.0, dot / (na * nb)))
    return 1.0 - sim


def negative_inner_product(a: Sequence[float], b: Sequence[float]) -> float:
    _check_dims(a, b)
    return -sum(x * y for x, y in zip(a, b))


def binary_quantize(v: Sequence[float]) -> int:
    """Pack FP32 vector signs into a Python arbitrary-precision bitmask (matches pgvector bit type)."""
    if not v:
        raise ValueError("Vector cannot be empty")
    bits = 0
    for idx, x in enumerate(v):
        if x >= 0.0:
            bits |= 1 << idx
    return bits


def hamming_distance(bits_a: int, bits_b: int) -> int:
    return (bits_a ^ bits_b).bit_count()


def tokenize(text: str) -> list[str]:
    return [t for t in TOKEN_RE.findall(text.lower()) if t not in STOPWORDS and len(t) > 1]


@dataclasses.dataclass(frozen=True)
class ChunkRecord:
    chunk_id: str
    tenant_id: str
    doc_id: str
    content: str
    content_sha256: str
    embedding: tuple[float, ...]
    binary_bits: int
    age_days: float = 0.0
    metadata: dict[str, Any] = dataclasses.field(default_factory=dict)


def chunk_document(
    *,
    doc_id: str,
    text: str,
    max_words: int = 120,
    overlap_words: int = 20,
) -> list[dict[str, Any]]:
    """Structure-aware overlapping chunker with deterministic SHA-256 deduplication."""
    if max_words < 10 or overlap_words < 0 or overlap_words >= max_words:
        raise ValueError("Invalid chunking window parameters")
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text.strip()) if p.strip()]
    words_stream: list[str] = []
    for p in paragraphs:
        words_stream.extend(p.split())
    if not words_stream:
        return []

    chunks: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    step = max_words - overlap_words
    idx = 0
    chunk_no = 0
    while idx < len(words_stream):
        slice_words = words_stream[idx : idx + max_words]
        body = " ".join(slice_words)
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        if digest not in seen_hashes:
            seen_hashes.add(digest)
            chunks.append({
                "chunk_id": f"{doc_id}#c{chunk_no:04d}",
                "doc_id": doc_id,
                "content": body,
                "content_sha256": digest,
                "word_count": len(slice_words),
            })
            chunk_no += 1
        if idx + max_words >= len(words_stream):
            break
        idx += step
    return chunks


class HybridPgVectorEngine:
    """In-memory reference engine mirroring PostgreSQL pgvector + tsvector + RRF SQL behavior."""

    def __init__(self) -> None:
        self._records: dict[str, ChunkRecord] = {}
        self._tokens: dict[str, list[str]] = {}

    def upsert(
        self,
        *,
        chunk_id: str,
        tenant_id: str,
        doc_id: str,
        content: str,
        embedding: Sequence[float],
        age_days: float = 0.0,
        metadata: dict[str, Any] | None = None,
    ) -> ChunkRecord:
        if not tenant_id or not chunk_id:
            raise ValueError("chunk_id and tenant_id must be non-empty")
        emb_t = tuple(float(x) for x in embedding)
        rec = ChunkRecord(
            chunk_id=chunk_id,
            tenant_id=tenant_id,
            doc_id=doc_id,
            content=content,
            content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
            embedding=emb_t,
            binary_bits=binary_quantize(emb_t),
            age_days=max(0.0, float(age_days)),
            metadata=dict(metadata or {}),
        )
        self._records[chunk_id] = rec
        self._tokens[chunk_id] = tokenize(content)
        return rec

    def _tenant_pool(self, tenant_id: str, filters: dict[str, Any] | None = None) -> list[ChunkRecord]:
        pool = [r for r in self._records.values() if r.tenant_id == tenant_id]
        if filters:
            pool = [r for r in pool if all(r.metadata.get(k) == v for k, v in filters.items())]
        return pool

    def dense_search(
        self,
        *,
        tenant_id: str,
        query_embedding: Sequence[float],
        top_k: int = 10,
        filters: dict[str, Any] | None = None,
    ) -> list[tuple[str, float]]:
        pool = self._tenant_pool(tenant_id, filters)
        scored = [(r.chunk_id, cosine_distance(query_embedding, r.embedding)) for r in pool]
        scored.sort(key=lambda x: (x[1], x[0]))
        return scored[:top_k]

    def binary_two_stage_search(
        self,
        *,
        tenant_id: str,
        query_embedding: Sequence[float],
        top_k: int = 10,
        oversample_factor: int = 4,
        filters: dict[str, Any] | None = None,
    ) -> list[tuple[str, float]]:
        """Stage 1: 1-bit Hamming shortlist; Stage 2: exact FP32 cosine rescore."""
        if oversample_factor < 1:
            raise ValueError("oversample_factor must be >= 1")
        pool = self._tenant_pool(tenant_id, filters)
        q_bits = binary_quantize(query_embedding)
        shortlist_k = max(top_k, top_k * oversample_factor)
        stage1 = sorted(((r, hamming_distance(q_bits, r.binary_bits)) for r in pool), key=lambda x: (x[1], x[0].chunk_id))
        candidates = [r for r, _ in stage1[:shortlist_k]]
        rescored = [(r.chunk_id, cosine_distance(query_embedding, r.embedding)) for r in candidates]
        rescored.sort(key=lambda x: (x[1], x[0]))
        return rescored[:top_k]

    def bm25_search(
        self,
        *,
        tenant_id: str,
        query_text: str,
        top_k: int = 10,
        k1: float = 1.5,
        b: float = 0.75,
        filters: dict[str, Any] | None = None,
    ) -> list[tuple[str, float]]:
        pool = self._tenant_pool(tenant_id, filters)
        q_terms = tokenize(query_text)
        if not pool or not q_terms:
            return []
        n_docs = len(pool)
        doc_lens = {r.chunk_id: len(self._tokens[r.chunk_id]) for r in pool}
        avgdl = max(1.0, sum(doc_lens.values()) / n_docs)

        df: dict[str, int] = {}
        for r in pool:
            for t in set(self._tokens[r.chunk_id]):
                df[t] = df.get(t, 0) + 1

        results: list[tuple[str, float]] = []
        for r in pool:
            toks = self._tokens[r.chunk_id]
            dl = doc_lens[r.chunk_id]
            score = 0.0
            for qt in q_terms:
                tf = toks.count(qt)
                if tf == 0:
                    continue
                doc_freq = df.get(qt, 0)
                idf = math.log(1.0 + (n_docs - doc_freq + 0.5) / (doc_freq + 0.5))
                score += idf * ((tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * dl / avgdl)))
            if score > 0.0:
                results.append((r.chunk_id, round(score, 6)))
        results.sort(key=lambda x: (-x[1], x[0]))
        return results[:top_k]

    def hybrid_rrf_search(
        self,
        *,
        tenant_id: str,
        query_text: str,
        query_embedding: Sequence[float],
        top_k: int = 10,
        rrf_k: int = 60,
        vec_weight: float = 1.0,
        lex_weight: float = 1.0,
        recency_half_life_days: float | None = None,
        filters: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute PostgreSQL-equivalent Hybrid RRF fusion with optional exponential recency boost."""
        if rrf_k < 1:
            raise ValueError("rrf_k must be >= 1")
        candidate_k = max(top_k * 3, 30)
        vec_hits = self.dense_search(tenant_id=tenant_id, query_embedding=query_embedding, top_k=candidate_k, filters=filters)
        lex_hits = self.bm25_search(tenant_id=tenant_id, query_text=query_text, top_k=candidate_k, filters=filters)

        vec_rank = {cid: idx for idx, (cid, _) in enumerate(vec_hits, start=1)}
        lex_rank = {cid: idx for idx, (cid, _) in enumerate(lex_hits, start=1)}
        all_ids = set(vec_rank.keys()) | set(lex_rank.keys())

        fused: list[dict[str, Any]] = []
        for cid in all_ids:
            score = 0.0
            if cid in vec_rank:
                score += vec_weight / (rrf_k + vec_rank[cid])
            if cid in lex_rank:
                score += lex_weight / (rrf_k + lex_rank[cid])
            rec = self._records[cid]
            if recency_half_life_days is not None and recency_half_life_days > 0:
                decay = 0.5 ** (rec.age_days / recency_half_life_days)
                score *= (0.7 + 0.3 * decay)
            fused.append({
                "chunk_id": cid,
                "doc_id": rec.doc_id,
                "rrf_score": round(score, 8),
                "vec_rank": vec_rank.get(cid),
                "lex_rank": lex_rank.get(cid),
            })
        fused.sort(key=lambda x: (-x["rrf_score"], x["chunk_id"]))
        return fused[:top_k]


# --- Offline Retrieval Evaluation Metrics ---

def evaluate_retrieval(retrieved_ids: Sequence[str], relevant_ids: set[str], k: int) -> dict[str, float]:
    """Compute Recall@K, Precision@K, MRR@K, and NDCG@K."""
    if k < 1:
        raise ValueError("k must be >= 1")
    top = list(retrieved_ids[:k])
    if not relevant_ids:
        return {"recall_at_k": 0.0, "precision_at_k": 0.0, "mrr_at_k": 0.0, "ndcg_at_k": 0.0}

    hits = [1 if cid in relevant_ids else 0 for cid in top]
    recall = sum(hits) / len(relevant_ids)
    precision = sum(hits) / len(top) if top else 0.0
    mrr = 0.0
    for idx, h in enumerate(hits, start=1):
        if h:
            mrr = 1.0 / idx
            break
    dcg = sum(h / math.log2(idx + 1) for idx, h in enumerate(hits, start=1))
    ideal_hits = min(k, len(relevant_ids))
    idcg = sum(1.0 / math.log2(idx + 1) for idx in range(1, ideal_hits + 1))
    ndcg = dcg / idcg if idcg > 0 else 0.0
    return {
        "recall_at_k": round(recall, 4),
        "precision_at_k": round(precision, 4),
        "mrr_at_k": round(mrr, 4),
        "ndcg_at_k": round(ndcg, 4),
    }
