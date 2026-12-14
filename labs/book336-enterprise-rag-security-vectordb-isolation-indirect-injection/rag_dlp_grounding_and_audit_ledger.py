#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency RAG Output DLP, Citation Grounding, Ingestion Provenance & HMAC Audit Ledger (Lab #121)
Pure Python 3.11+ standard library only. Zero external dependencies, zero network calls.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

DLP_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("US_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("OPENAI_OR_STRIPE_KEY", re.compile(r"\b(sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,})\b")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("CREDIT_CARD_PAN", re.compile(r"\b(?:4\d{3}|5[1-5]\d{2})[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b")),
    ("MARKDOWN_EXFIL_URL", re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*(secret|token|key|data|ssn|pwd)=", re.IGNORECASE)),
]

CITATION_RE = re.compile(r"\[chunk:([A-Za-z0-9._-]+)\]")


class OutputDlpAndCitationVerifier:
    """Enforces output DLP/secret exfiltration blocking and authorized chunk citation grounding."""

    def scan_output_dlp(self, answer_text: str) -> Dict[str, Any]:
        hits: List[str] = []
        for label, pat in DLP_PATTERNS:
            if pat.search(answer_text):
                hits.append(label)
        return {"blocked": len(hits) > 0, "dlp_hits": sorted(set(hits))}

    def redact_output(self, answer_text: str) -> str:
        out = answer_text
        for label, pat in DLP_PATTERNS:
            out = pat.sub(f"[REDACTED_{label}]", out)
        return out

    def verify_citations(self, answer_text: str, authorized_chunk_ids: Set[str]) -> Dict[str, Any]:
        cited = set(CITATION_RE.findall(answer_text))
        if not cited:
            return {"grounded": False, "reason": "NO_CITATIONS_PRESENT", "cited": [], "unauthorized": []}
        unauthorized = sorted(cited - authorized_chunk_ids)
        if unauthorized:
            return {
                "grounded": False,
                "reason": "UNAUTHORIZED_OR_FABRICATED_CITATION",
                "cited": sorted(cited),
                "unauthorized": unauthorized,
            }
        return {"grounded": True, "reason": "OK", "cited": sorted(cited), "unauthorized": []}


class IngestionProvenanceGate:
    """Verifies document SHA-256 provenance, connector allowlists, and parser safety ceilings."""

    def __init__(
        self,
        trusted_connectors: Set[str],
        max_file_bytes: int = 25 * 1024 * 1024,
        max_decompression_ratio: float = 20.0,
    ) -> None:
        self.trusted_connectors = set(trusted_connectors)
        self.max_file_bytes = max_file_bytes
        self.max_decompression_ratio = max_decompression_ratio

    @staticmethod
    def sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def evaluate_document(
        self,
        connector_id: str,
        raw_bytes: bytes,
        declared_sha256: str,
        expanded_bytes: int,
        has_macros_or_scripts: bool = False,
    ) -> Tuple[bool, str]:
        if connector_id not in self.trusted_connectors:
            return False, f"UNTRUSTED_CONNECTOR:{connector_id}"
        if len(raw_bytes) == 0 or len(raw_bytes) > self.max_file_bytes:
            return False, "FILE_SIZE_VIOLATION"
        actual_sha = self.sha256_bytes(raw_bytes)
        if not hmac.compare_digest(actual_sha, declared_sha256.lower()):
            return False, "SHA256_PROVENANCE_MISMATCH"
        ratio = expanded_bytes / max(1, len(raw_bytes))
        if ratio > self.max_decompression_ratio:
            return False, f"DECOMPRESSION_BOMB_RATIO:{ratio:.2f}"
        if has_macros_or_scripts:
            return False, "ACTIVE_MACROS_OR_SCRIPTS_BLOCKED"
        return True, "ADMITTED"


@dataclass
class RagLedgerEntry:
    index: int
    timestamp: int
    event_type: str
    tenant_hash: str
    principal_hash: str
    decision: str
    rule_code: str
    prev_hash: str
    entry_hash: str


class RagSecurityAuditLedger:
    """Tamper-evident HMAC-SHA256 audit ledger for RAG retrieval, injection & DLP events."""

    def __init__(self, hmac_secret: str) -> None:
        if len(hmac_secret) < 16:
            raise ValueError("HMAC secret must be >= 16 characters")
        self._secret = hmac_secret.encode("utf-8")
        self.entries: List[RagLedgerEntry] = []

    @staticmethod
    def hash_id(val: str) -> str:
        return hashlib.sha256(val.encode("utf-8")).hexdigest()[:24]

    def _sign(
        self,
        index: int,
        timestamp: int,
        event_type: str,
        tenant_hash: str,
        principal_hash: str,
        decision: str,
        rule_code: str,
        prev_hash: str,
    ) -> str:
        blob = json.dumps(
            {
                "decision": decision,
                "event_type": event_type,
                "index": index,
                "prev_hash": prev_hash,
                "principal_hash": principal_hash,
                "rule_code": rule_code,
                "tenant_hash": tenant_hash,
                "timestamp": timestamp,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._secret, blob, hashlib.sha256).hexdigest()

    def append(
        self,
        timestamp: int,
        event_type: str,
        tenant_id: str,
        principal_id: str,
        decision: str,
        rule_code: str,
    ) -> RagLedgerEntry:
        idx = len(self.entries)
        prev = self.entries[-1].entry_hash if self.entries else "0" * 64
        th = self.hash_id(tenant_id)
        ph = self.hash_id(principal_id)
        eh = self._sign(idx, timestamp, event_type, th, ph, decision, rule_code, prev)
        e = RagLedgerEntry(idx, timestamp, event_type, th, ph, decision, rule_code, prev, eh)
        self.entries.append(e)
        return e

    def verify_chain(self) -> Tuple[bool, str]:
        prev = "0" * 64
        for idx, e in enumerate(self.entries):
            if e.index != idx:
                return False, f"INDEX_GAP_AT_{idx}"
            if e.prev_hash != prev:
                return False, f"BROKEN_PREV_HASH_AT_{idx}"
            expected = self._sign(
                e.index, e.timestamp, e.event_type, e.tenant_hash, e.principal_hash, e.decision, e.rule_code, e.prev_hash
            )
            if not hmac.compare_digest(expected, e.entry_hash):
                return False, f"HMAC_MISMATCH_AT_{idx}"
            prev = e.entry_hash
        return True, f"VERIFIED_{len(self.entries)}_ENTRIES"
