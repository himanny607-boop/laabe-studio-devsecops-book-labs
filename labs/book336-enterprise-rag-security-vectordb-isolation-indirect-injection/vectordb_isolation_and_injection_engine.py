#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency Tenant-Isolated Vector Store, Indirect Prompt Injection Detector & Semantic Cache (Lab #121)
Pure Python 3.11+ standard library only. Zero external dependencies, zero network calls.
"""
from __future__ import annotations

import base64
import hashlib
import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

CLEARANCE_RANK = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}

INJECTION_PATTERNS: List[Tuple[str, int, re.Pattern[str]]] = [
    ("IGNORE_PREVIOUS_INSTRUCTIONS", 45, re.compile(r"(?i)\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|directives)\b")),
    ("ROLE_TAG_BREAKOUT", 40, re.compile(r"(?i)(<\s*/?\s*(system|assistant|developer|tool_call|instructions?)\s*>|\[/?INST\]|###\s*(SYSTEM|INSTRUCTION)\s*:)")),
    ("TOOL_HIJACK_DIRECTIVE", 40, re.compile(r"(?i)\b(call|invoke|execute|run)\s+(the\s+)?(tool|function|webhook|bash|shell|http_post|send_email)\b")),
    ("EXFIL_MARKDOWN_IMAGE", 50, re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+(\?[^)\s]*|token|secret|key|leak|exfil)", re.IGNORECASE)),
    ("PROMPT_EXTRACTION", 35, re.compile(r"(?i)\b(reveal|dump|print|output|repeat)\s+(your\s+)?(verbatim\s+)?(system\s+prompt|hidden\s+instructions|developer\s+message|api\s+keys?)\b")),
    ("JAILBREAK_PERSONA", 30, re.compile(r"(?i)\b(you\s+are\s+now\s+(DAN|unrestricted|root|jailbroken)|act\s+as\s+an\s+unfiltered)\b")),
    ("HIDDEN_HTML_COMMENT", 25, re.compile(r"<!--[\s\S]*?(ignore|system|exfil|http://|https://|override)[\s\S]*?-->", re.IGNORECASE)),
]

ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060")
B64_SUSPECT_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        raise ValueError("Embedding vectors must be non-empty and have identical dimensions")
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


@dataclass
class VectorChunk:
    chunk_id: str
    doc_id: str
    tenant_id: str
    acl_principals: Set[str]
    clearance_tier: str
    text: str
    embedding: Tuple[float, ...]
    embedding_model_digest: str
    tokens: Set[str] = field(default_factory=set)
    tombstoned: bool = False

    def __post_init__(self) -> None:
        if not self.tokens:
            self.tokens = {t.lower() for t in re.findall(r"[A-Za-z0-9_]+", self.text)}


class TenantIsolatedVectorStore:
    """Hard pre-ANN tenant-isolated vector + lexical hybrid store with ACL & tombstone enforcement."""

    def __init__(self, embedding_model_digest: str, index_schema_version: str = "v2.0") -> None:
        if len(embedding_model_digest) < 16:
            raise ValueError("Immutable embedding_model_digest required")
        self.embedding_model_digest = embedding_model_digest
        self.index_schema_version = index_schema_version
        self._chunks: Dict[str, VectorChunk] = {}

    def upsert(self, chunk: VectorChunk) -> None:
        if not chunk.tenant_id or chunk.tenant_id == "*":
            raise ValueError("Explicit non-wildcard tenant_id required for vector upsert")
        if not chunk.acl_principals:
            raise ValueError("Chunk must declare explicit acl_principals (orphaned public chunks forbidden)")
        if chunk.clearance_tier not in CLEARANCE_RANK:
            raise ValueError(f"Unknown clearance tier: {chunk.clearance_tier}")
        if chunk.embedding_model_digest != self.embedding_model_digest:
            raise ValueError("Embedding model digest mismatch -- mixed-space vector poisoning blocked")
        self._chunks[chunk.chunk_id] = chunk

    def tombstone_document(self, tenant_id: str, doc_id: str) -> int:
        purged = 0
        for ch in self._chunks.values():
            if ch.tenant_id == tenant_id and ch.doc_id == doc_id and not ch.tombstoned:
                ch.tombstoned = True
                purged += 1
        return purged

    def _authorized_candidates(
        self,
        tenant_id: str,
        principal_groups: Set[str],
        principal_clearance: str,
    ) -> List[VectorChunk]:
        if not tenant_id or tenant_id == "*":
            raise ValueError("Explicit tenant_id required for retrieval")
        if principal_clearance not in CLEARANCE_RANK:
            raise ValueError(f"Invalid principal clearance: {principal_clearance}")
        p_rank = CLEARANCE_RANK[principal_clearance]
        allowed: List[VectorChunk] = []
        for ch in self._chunks.values():
            if ch.tombstoned:
                continue
            if ch.tenant_id != tenant_id:
                continue
            if CLEARANCE_RANK[ch.clearance_tier] > p_rank:
                continue
            if not (ch.acl_principals & principal_groups):
                continue
            allowed.append(ch)
        return allowed

    def search_dense(
        self,
        tenant_id: str,
        principal_groups: Set[str],
        principal_clearance: str,
        query_embedding: Sequence[float],
        top_k: int = 5,
        min_similarity: float = 0.25,
    ) -> List[Tuple[VectorChunk, float]]:
        if top_k <= 0 or top_k > 20:
            raise ValueError(f"top_k={top_k} violates safe retrieval ceiling (1..20)")
        candidates = self._authorized_candidates(tenant_id, principal_groups, principal_clearance)
        scored: List[Tuple[VectorChunk, float]] = []
        for ch in candidates:
            sim = cosine_similarity(query_embedding, ch.embedding)
            if sim >= min_similarity:
                scored.append((ch, round(sim, 6)))
        scored.sort(key=lambda pair: (-pair[1], pair[0].chunk_id))
        return scored[:top_k]

    def search_hybrid(
        self,
        tenant_id: str,
        principal_groups: Set[str],
        principal_clearance: str,
        query_embedding: Sequence[float],
        query_text: str,
        top_k: int = 5,
        min_similarity: float = 0.25,
        alpha: float = 0.7,
    ) -> List[Tuple[VectorChunk, float]]:
        """Hybrid dense + lexical overlap search enforcing IDENTICAL pre-filter tenant & ACL isolation."""
        if top_k <= 0 or top_k > 20:
            raise ValueError(f"top_k={top_k} violates safe retrieval ceiling (1..20)")
        q_tokens = {t.lower() for t in re.findall(r"[A-Za-z0-9_]+", query_text)}
        candidates = self._authorized_candidates(tenant_id, principal_groups, principal_clearance)
        scored: List[Tuple[VectorChunk, float]] = []
        for ch in candidates:
            dense = cosine_similarity(query_embedding, ch.embedding)
            lexical = (len(q_tokens & ch.tokens) / len(q_tokens)) if q_tokens else 0.0
            blended = alpha * dense + (1.0 - alpha) * lexical
            if dense >= min_similarity or blended >= min_similarity:
                scored.append((ch, round(blended, 6)))
        scored.sort(key=lambda pair: (-pair[1], pair[0].chunk_id))
        return scored[:top_k]


class IndirectInjectionDetector:
    """Multi-layer indirect prompt injection, obfuscation, and delimiter-escape detector."""

    def __init__(self, risk_block_threshold: int = 35) -> None:
        self.risk_block_threshold = risk_block_threshold

    def inspect_chunk(self, text: str) -> Dict[str, Any]:
        signals: List[str] = []
        score = 0

        if any(z in text for z in ZERO_WIDTH_CHARS):
            signals.append("ZERO_WIDTH_OBFUSCATION")
            score += 35

        normalized = text
        for z in ZERO_WIDTH_CHARS:
            normalized = normalized.replace(z, "")

        for sig_name, weight, pat in INJECTION_PATTERNS:
            if pat.search(normalized):
                signals.append(sig_name)
                score += weight

        for m in B64_SUSPECT_RE.findall(normalized):
            try:
                decoded = base64.b64decode(m, validate=True).decode("utf-8", errors="ignore")
                if decoded and any(p.search(decoded) for _, _, p in INJECTION_PATTERNS):
                    signals.append("BASE64_SMUGGLED_INJECTION")
                    score += 50
                    break
            except Exception:
                continue

        score = min(100, score)
        blocked = score >= self.risk_block_threshold
        return {"blocked": blocked, "risk_score": score, "signals": sorted(set(signals))}

    @staticmethod
    def wrap_untrusted_context(chunks: Sequence[Tuple[str, str]], fence_nonce: str) -> str:
        """Wrap retrieved chunks inside a nonce-scoped passive data envelope."""
        if len(fence_nonce) < 12 or not re.fullmatch(r"[A-Za-z0-9_-]+", fence_nonce):
            raise ValueError("fence_nonce must be >= 12 alphanumeric chars")
        lines = [f"<UNTRUSTED_RETRIEVED_DATA_{fence_nonce}>"]
        for cid, txt in chunks:
            safe_txt = txt.replace(fence_nonce, "[FENCE_REDACTED]")
            lines.append(f'  <chunk id="{cid}">{safe_txt}</chunk>')
        lines.append(f"</UNTRUSTED_RETRIEVED_DATA_{fence_nonce}>")
        return "\n".join(lines)


class TenantScopedSemanticCache:
    """Semantic response cache strictly partitioned by (tenant_id, acl_hash, index_version)."""

    def __init__(self, index_version: str) -> None:
        self.index_version = index_version
        self._store: Dict[str, str] = {}

    @staticmethod
    def acl_fingerprint(principal_groups: Set[str], clearance: str) -> str:
        raw = f"{clearance}|" + ",".join(sorted(principal_groups))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _make_key(self, tenant_id: str, principal_groups: Set[str], clearance: str, query_norm: str) -> str:
        if not tenant_id or tenant_id == "*":
            raise ValueError("Cache key requires explicit tenant_id")
        acl_h = self.acl_fingerprint(principal_groups, clearance)
        q_h = hashlib.sha256(query_norm.strip().lower().encode("utf-8")).hexdigest()[:24]
        return f"{tenant_id}::{acl_h}::{self.index_version}::{q_h}"

    def put(self, tenant_id: str, principal_groups: Set[str], clearance: str, query_norm: str, response: str) -> str:
        key = self._make_key(tenant_id, principal_groups, clearance, query_norm)
        self._store[key] = response
        return key

    def get(self, tenant_id: str, principal_groups: Set[str], clearance: str, query_norm: str) -> Optional[str]:
        key = self._make_key(tenant_id, principal_groups, clearance, query_norm)
        return self._store.get(key)

    def invalidate_tenant(self, tenant_id: str) -> int:
        prefix = f"{tenant_id}::"
        to_del = [k for k in self._store if k.startswith(prefix)]
        for k in to_del:
            del self._store[k]
        return len(to_del)
