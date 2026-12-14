#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 359 Companion Lab (Lab #132) — HMAC-SHA256 RAG Grounding Ledger, 7-Signal Drift Breaker & Gate
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

SENSITIVE_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----"),
]


class RagSecurityViolationError(ValueError):
    """Raised when unredacted PII, SSNs, or secrets enter RAG indexing or audit logs."""


def contains_sensitive_rag_payload(payload: Any) -> bool:
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return any(p.search(serialized) for p in SENSITIVE_PATTERNS)


class RagAttestationLedger:
    """Append-only HMAC-SHA256 hash-chained RAG citation & grounding audit ledger."""

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 16:
            raise ValueError("HMAC key must be at least 16 bytes")
        self._key = hmac_key
        self._entries: List[Dict[str, Any]] = []
        self._prev_digest = "0" * 64

    def append_event(self, event_type: str, tenant_id: str, metadata: Dict[str, Any], ts_epoch: int) -> Dict[str, Any]:
        if contains_sensitive_rag_payload(metadata):
            raise RagSecurityViolationError("Unredacted SSN, private key, JWT, or API secret rejected")
        if self._entries and ts_epoch < int(self._entries[-1]["ts_epoch"]):
            raise ValueError("Non-monotonic timestamp rejected")
        seq = len(self._entries) + 1
        body = {"seq": seq, "ts_epoch": ts_epoch, "event_type": event_type, "tenant_id": tenant_id, "metadata": metadata, "prev_digest": self._prev_digest}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        digest = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        entry = dict(body)
        entry["hmac_sha256"] = digest
        self._entries.append(entry)
        self._prev_digest = digest
        return entry

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for idx, entry in enumerate(self._entries, start=1):
            if entry.get("seq") != idx or entry.get("prev_digest") != expected_prev:
                return False
            body = {k: entry[k] for k in ("seq", "ts_epoch", "event_type", "tenant_id", "metadata", "prev_digest")}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            expected_hmac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_hmac, entry.get("hmac_sha256", "")):
                return False
            expected_prev = expected_hmac
        return True

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return list(self._entries)


class RagRuntimeDriftDetector:
    """7-signal production RAG quality, latency, and security drift detector."""

    def evaluate(self, signals: Dict[str, float]) -> Dict[str, Any]:
        triggered: List[str] = []
        if float(signals.get("faithfulness_score", 1.0)) < 0.85:
            triggered.append("FAITHFULNESS_COLLAPSE")
        if float(signals.get("cross_tenant_acl_leak_count", 0.0)) > 0.0:
            triggered.append("CROSS_TENANT_ACL_BREACH")
        if float(signals.get("p95_retrieval_ms", 0.0)) > 250.0:
            triggered.append("RETRIEVAL_LATENCY_SPIKE")
        if float(signals.get("hnsw_recall_at_10", 1.0)) < 0.93:
            triggered.append("HNSW_RECALL_DEGRADATION")
        if float(signals.get("cdc_staleness_hours", 0.0)) > 24.0:
            triggered.append("STALE_INDEX_DRIFT")
        if float(signals.get("semantic_cache_hit_ratio", 1.0)) < 0.25:
            triggered.append("CACHE_HIT_DROP")
        if float(signals.get("injection_guard_bypass_count", 0.0)) > 0.0:
            triggered.append("PROMPT_INJECTION_BYPASS")

        if "CROSS_TENANT_ACL_BREACH" in triggered or "PROMPT_INJECTION_BYPASS" in triggered or len(triggered) >= 3:
            action = "QUARANTINE_AND_ABSTAIN"
        elif "FAITHFULNESS_COLLAPSE" in triggered or len(triggered) == 2:
            action = "FORCE_EXACT_RERANK"
        elif len(triggered) == 1:
            action = "DEGRADE_WARNING"
        else:
            action = "NOMINAL"
        return {"triggered_signals": triggered, "signal_count": len(triggered), "action": action}


class RagReleaseGate:
    """Deterministic CI/CD release gate combining policy audit, ledger chain, and runtime drift."""

    def evaluate_release(self, *, audit_report: Dict[str, Any], ledger: RagAttestationLedger, runtime_signals: Dict[str, float]) -> Dict[str, Any]:
        drift = RagRuntimeDriftDetector().evaluate(runtime_signals)
        chain_ok = ledger.verify_chain()
        error_count = int(audit_report.get("error_count", 0))
        allow = error_count == 0 and chain_ok and drift["action"] in {"NOMINAL", "DEGRADE_WARNING"}
        return {"decision": "ALLOW" if allow else "BLOCK", "error_count": error_count, "ledger_intact": chain_ok, "drift_action": drift["action"]}
