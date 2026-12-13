#!/usr/bin/env python3
"""
Book276 Companion Lab -- Structure-Aware Chunking, Hybrid BM25+Dense RRF Retrieval with ACL Pre-Filtering,
and Offline RAG Evaluation Metrics (Recall@K, Precision@K, MRR, NDCG@K, Faithfulness & CI Regression Gate).
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

WORD_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_\-']*")


def tokenize(text: str) -> list[str]:
    return [m.group(0).lower() for m in WORD_RE.finditer(text)]


@dataclass(frozen=True)
class ChunkRecord:
    chunk_id: str
    doc_id: str
    tenant_id: str
    acl_groups: tuple[str, ...]
    heading: str
    text: str
    token_count: int
    embedding: tuple[float, ...] = ()


def chunk_document(
    doc_id: str,
    markdown_text: str,
    *,
    tenant_id: str = "default",
    acl_groups: tuple[str, ...] = ("public",),
    max_tokens: int = 240,
    overlap_tokens: int = 32,
) -> list[ChunkRecord]:
    """Structure-aware Markdown chunker preserving section headings and bounded token overlap."""
    if max_tokens < 20:
        raise ValueError("max_tokens must be >= 20")
    if overlap_tokens < 0 or overlap_tokens >= max_tokens:
        raise ValueError("overlap_tokens must be in [0, max_tokens)")

    sections: list[tuple[str, list[str]]] = []
    cur_heading = "Document Root"
    cur_paras: list[str] = []
    buf: list[str] = []

    for raw in markdown_text.splitlines():
        s = raw.strip()
        if s.startswith("#"):
            if buf:
                cur_paras.append(" ".join(buf))
                buf = []
            if cur_paras:
                sections.append((cur_heading, cur_paras))
                cur_paras = []
            cur_heading = s.lstrip("#").strip() or "Untitled Section"
        elif not s:
            if buf:
                cur_paras.append(" ".join(buf))
                buf = []
        else:
            buf.append(s)
    if buf:
        cur_paras.append(" ".join(buf))
    if cur_paras:
        sections.append((cur_heading, cur_paras))

    chunks: list[ChunkRecord] = []
    idx = 0
    for heading, paras in sections:
        words: list[str] = []
        for p in paras:
            words.extend(p.split())
        if not words:
            continue
        pos = 0
        step = max(1, max_tokens - overlap_tokens)
        while pos < len(words):
            window = words[pos : pos + max_tokens]
            body = f"[{heading}] " + " ".join(window)
            idx += 1
            chunks.append(
                ChunkRecord(
                    chunk_id=f"{doc_id}#c{idx:03d}",
                    doc_id=doc_id,
                    tenant_id=tenant_id,
                    acl_groups=acl_groups,
                    heading=heading,
                    text=body,
                    token_count=len(window),
                )
            )
            if pos + max_tokens >= len(words):
                break
            pos += step
    return chunks


def compute_chunk_quality_stats(chunks: list[ChunkRecord]) -> dict[str, Any]:
    if not chunks:
        return {"count": 0, "min_tokens": 0, "max_tokens": 0, "avg_tokens": 0.0, "empty_chunks": 0}
    counts = [c.token_count for c in chunks]
    return {
        "count": len(chunks),
        "min_tokens": min(counts),
        "max_tokens": max(counts),
        "avg_tokens": round(sum(counts) / len(counts), 2),
        "empty_chunks": sum(1 for c in counts if c == 0),
    }


def cosine_similarity(a: tuple[float, ...], b: tuple[float, ...]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return round(dot / (na * nb), 6)


def bm25_rank(
    query: str,
    corpus: list[ChunkRecord],
    *,
    k1: float = 1.5,
    b: float = 0.75,
) -> list[tuple[str, float]]:
    """Deterministic Okapi BM25 lexical ranker."""
    q_terms = tokenize(query)
    if not q_terms or not corpus:
        return []
    docs_tokens = [tokenize(c.text) for c in corpus]
    n_docs = len(corpus)
    avgdl = sum(len(dt) for dt in docs_tokens) / max(1, n_docs)

    df: Counter[str] = Counter()
    for dt in docs_tokens:
        for term in set(dt):
            df[term] += 1

    scored: list[tuple[str, float]] = []
    for chunk, dt in zip(corpus, docs_tokens):
        tf = Counter(dt)
        dl = len(dt)
        score = 0.0
        for term in q_terms:
            if term not in tf:
                continue
            idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
            denom = tf[term] + k1 * (1.0 - b + b * (dl / max(1.0, avgdl)))
            score += idf * ((tf[term] * (k1 + 1.0)) / max(1e-9, denom))
        scored.append((chunk.chunk_id, round(score, 6)))
    scored.sort(key=lambda x: (-x[1], x[0]))
    return scored


def reciprocal_rank_fusion(
    ranked_lists: list[list[str]],
    *,
    k_rrf: int = 60,
) -> list[tuple[str, float]]:
    """Fuse multiple ranked ID lists via Reciprocal Rank Fusion (RRF)."""
    scores: dict[str, float] = {}
    for lst in ranked_lists:
        for rank, cid in enumerate(lst, 1):
            scores[cid] = scores.get(cid, 0.0) + 1.0 / (k_rrf + rank)
    out = [(cid, round(sc, 6)) for cid, sc in scores.items()]
    out.sort(key=lambda x: (-x[1], x[0]))
    return out


def hybrid_acl_retrieve(
    query: str,
    query_embedding: tuple[float, ...],
    corpus: list[ChunkRecord],
    *,
    principal_tenant: str,
    principal_groups: set[str],
    top_k: int = 5,
    k_rrf: int = 60,
) -> list[dict[str, Any]]:
    """Strict tenant + ACL pre-filtered hybrid BM25 + dense cosine RRF retrieval."""
    # Pre-filter BEFORE scoring so unauthorized chunks can never leak or distort IDF/rankings
    allowed = [
        c
        for c in corpus
        if c.tenant_id == principal_tenant and (bool(principal_groups.intersection(c.acl_groups)))
    ]
    if not allowed:
        return []

    by_id = {c.chunk_id: c for c in allowed}
    bm25_scores = bm25_rank(query, allowed)
    bm25_map = dict(bm25_scores)
    dense_scores = sorted(
        [(c.chunk_id, cosine_similarity(query_embedding, c.embedding)) for c in allowed],
        key=lambda x: (-x[1], x[0]),
    )
    dense_map = dict(dense_scores)

    fused = reciprocal_rank_fusion(
        [[cid for cid, _ in bm25_scores], [cid for cid, _ in dense_scores]],
        k_rrf=k_rrf,
    )
    results = []
    for cid, rrf_sc in fused[:top_k]:
        c = by_id[cid]
        results.append(
            {
                "chunk_id": cid,
                "doc_id": c.doc_id,
                "tenant_id": c.tenant_id,
                "rrf_score": rrf_sc,
                "bm25_score": bm25_map.get(cid, 0.0),
                "dense_score": dense_map.get(cid, 0.0),
                "text": c.text,
            }
        )
    return results


def evaluate_retrieval_metrics(
    retrieved_ids: list[str],
    relevant_ids: set[str],
    *,
    k: int = 5,
) -> dict[str, float]:
    """Compute Recall@K, Precision@K, MRR, and NDCG@K."""
    if k <= 0:
        raise ValueError("k must be positive")
    top = retrieved_ids[:k]
    hits = [1 if cid in relevant_ids else 0 for cid in top]
    recall = sum(hits) / max(1, len(relevant_ids)) if relevant_ids else 0.0
    precision = sum(hits) / k
    mrr = 0.0
    for idx, h in enumerate(hits, 1):
        if h:
            mrr = 1.0 / idx
            break
    dcg = sum(h / math.log2(idx + 1) for idx, h in enumerate(hits, 1))
    ideal_hits = min(k, len(relevant_ids))
    idcg = sum(1.0 / math.log2(idx + 1) for idx in range(1, ideal_hits + 1))
    ndcg = (dcg / idcg) if idcg > 0 else 0.0
    return {
        "recall_at_k": round(recall, 4),
        "precision_at_k": round(precision, 4),
        "mrr": round(mrr, 4),
        "ndcg_at_k": round(ndcg, 4),
    }


def evaluate_faithfulness(
    answer_text: str,
    context_chunks: dict[str, str],
    *,
    min_token_overlap: float = 0.45,
) -> dict[str, Any]:
    """Verify atomic sentence claims against cited [chunk_id] spans and compute faithfulness score."""
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", answer_text.strip()) if s.strip()]
    if not sentences:
        return {"total_claims": 0, "grounded_claims": 0, "faithfulness": 0.0, "ungrounded": []}

    stopwords = {"the", "a", "an", "is", "are", "was", "were", "to", "of", "in", "on", "for", "and", "or", "with", "that", "this", "by", "as", "it", "be"}
    grounded = 0
    ungrounded: list[str] = []

    for sent in sentences:
        cited = re.findall(r"\[([A-Za-z0-9_#.\-]+)\]", sent)
        valid_cited = [cid for cid in cited if cid in context_chunks]
        if not valid_cited:
            ungrounded.append(sent)
            continue
        claim_clean = re.sub(r"\[[A-Za-z0-9_#.\-]+\]", "", sent)
        claim_tokens = [t for t in tokenize(claim_clean) if t not in stopwords and len(t) > 1]
        if not claim_tokens:
            grounded += 1
            continue
        ctx_tokens = set()
        for cid in valid_cited:
            ctx_tokens.update(tokenize(context_chunks[cid]))
        matched = sum(1 for t in claim_tokens if t in ctx_tokens)
        ratio = matched / len(claim_tokens)
        if ratio >= min_token_overlap:
            grounded += 1
        else:
            ungrounded.append(sent)

    return {
        "total_claims": len(sentences),
        "grounded_claims": grounded,
        "faithfulness": round(grounded / len(sentences), 4),
        "ungrounded": ungrounded,
    }


def run_ci_eval_gate(
    baseline_metrics: dict[str, float],
    candidate_metrics: dict[str, float],
    *,
    floors: dict[str, float] | None = None,
    max_regression_delta: float = 0.03,
) -> dict[str, Any]:
    """Deterministic CI release gate checking absolute metric floors and regression deltas."""
    active_floors = floors or {"recall_at_k": 0.80, "mrr": 0.70, "faithfulness": 0.85}
    failures: list[str] = []
    deltas: dict[str, float] = {}
    for metric, floor in active_floors.items():
        cand = float(candidate_metrics.get(metric, 0.0))
        base = float(baseline_metrics.get(metric, 0.0))
        delta = round(cand - base, 4)
        deltas[metric] = delta
        if cand < floor:
            failures.append(f"{metric}={cand:.4f} below floor {floor:.4f}")
        if delta < -max_regression_delta:
            failures.append(f"{metric} regressed by {delta:.4f} (limit -{max_regression_delta:.4f})")
    return {
        "passed": len(failures) == 0,
        "deltas": deltas,
        "failures": failures,
    }
