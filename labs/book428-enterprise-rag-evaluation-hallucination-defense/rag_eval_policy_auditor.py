#!/usr/bin/env python3
"""Enterprise RAG Evaluation & Hallucination Defense 18-rule static auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("RAGE001", "error", "FaithfulnessScoreFloor", "Production RAG responses must achieve >= 0.92 groundedness/faithfulness against retrieved chunks."),
    ("RAGE002", "error", "CitationPrecisionFloor", "Inline claims must maintain >= 0.95 verified citation precision pointing to exact source spans."),
    ("RAGE003", "error", "ContextRecallFloor", "Hybrid retrieval pipelines must sustain >= 0.88 context recall@K across golden eval benchmarks."),
    ("RAGE004", "error", "HallucinationRateCeiling", "Unsupported or fabricated claim rate must remain <= 1.5% across production evaluation suites."),
    ("RAGE005", "error", "AbstentionOnLowConfidenceEnabled", "RAG generator must abstain cleanly when top reranked evidence falls below confidence floor."),
    ("RAGE006", "error", "IndirectPromptInjectionSanitizer", "Retrieved document chunks must pass instruction-stripping and indirect prompt-injection sanitization."),
    ("RAGE007", "error", "TenantAclChunkIsolationEnforced", "Vector and BM25 queries must enforce pre-retrieval tenant and RBAC document ACL predicates."),
    ("RAGE008", "error", "HybridRetrievalAndCrossEncoderRerank", "Production retrieval must pair dense embeddings with lexical BM25 and cross-encoder reranking."),
    ("RAGE009", "error", "ZeroSecretsOrPiiInRetrievedContext", "Retrieved chunks and evaluation traces must redact API keys, bearer tokens, and raw PII."),
    ("RAGE010", "error", "ChunkLineageAndHashProvenance", "Every indexed chunk must carry SHA-256 content hash, source URI, and ingestion timestamp."),
    ("RAGE011", "error", "HmacEvalAttestationLedgerEnabled", "CI and production RAG evaluation verdicts must be anchored in an HMAC-SHA256 ledger."),
    ("RAGE012", "error", "GoldenDatasetCiRegressionGate", "Every prompt, chunker, or model change must pass the fail-closed golden evaluation CI gate."),
    ("RAGE013", "warning", "RetrievalP95LatencyCeiling", "Hybrid retrieval + cross-encoder reranking p95 latency must remain <= 180 ms."),
    ("RAGE014", "warning", "SemanticCacheTtlBounded", "Semantic response cache TTL must be bounded between 1 and <= 24 hours to prevent stale facts."),
    ("RAGE015", "warning", "AnswerRelevanceScoreFloor", "Generated answers must achieve >= 0.90 semantic relevance score against user queries."),
    ("RAGE016", "warning", "ChunkTokenOverlapBounded", "Document chunking sliding-window overlap must remain between 10% and 25% of chunk size."),
    ("RAGE017", "warning", "MandatoryRagEvalAttributionTags", "Every RAG pipeline manifest must declare pipeline, owner, corpus_tier, and env tags."),
    ("RAGE018", "warning", "WeeklyRedTeamEvalSweepCadence", "Adversarial hallucination and indirect-injection red-team eval sweeps must run <= every 7 days."),
]


def build_hardened_rag_policy() -> dict[str, Any]:
    """Return a compliant 2027 Enterprise RAG Evaluation & Hallucination Defense manifest."""
    return {
        "pipeline_name": "laabe-enterprise-rag-prod",
        "faithfulness_score": 0.96,
        "citation_precision": 0.97,
        "context_recall": 0.92,
        "hallucination_rate_pct": 0.8,
        "abstention_on_low_confidence": True,
        "indirect_injection_sanitizer_enabled": True,
        "tenant_acl_filter_enforced": True,
        "hybrid_bm25_dense_rerank_enabled": True,
        "chunk_pii_secret_redaction": True,
        "chunk_sha256_lineage_required": True,
        "hmac_eval_ledger_enabled": True,
        "golden_dataset_ci_gate_enabled": True,
        "retrieval_p95_ms": 115.0,
        "semantic_cache_ttl_hours": 6,
        "answer_relevance_score": 0.94,
        "chunk_overlap_pct": 15,
        "tags": {
            "pipeline": "enterprise-knowledge-rag",
            "owner": "ai-reliability-eng",
            "corpus_tier": "tier0-confidential",
            "env": "prod",
        },
        "red_team_eval_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "RAGE001": lambda p: float(p.get("faithfulness_score", 0.0)) >= 0.92,
        "RAGE002": lambda p: float(p.get("citation_precision", 0.0)) >= 0.95,
        "RAGE003": lambda p: float(p.get("context_recall", 0.0)) >= 0.88,
        "RAGE004": lambda p: 0.0 <= float(p.get("hallucination_rate_pct", 99.0)) <= 1.5,
        "RAGE005": lambda p: bool(p.get("abstention_on_low_confidence")),
        "RAGE006": lambda p: bool(p.get("indirect_injection_sanitizer_enabled")),
        "RAGE007": lambda p: bool(p.get("tenant_acl_filter_enforced")),
        "RAGE008": lambda p: bool(p.get("hybrid_bm25_dense_rerank_enabled")),
        "RAGE009": lambda p: bool(p.get("chunk_pii_secret_redaction")),
        "RAGE010": lambda p: bool(p.get("chunk_sha256_lineage_required")),
        "RAGE011": lambda p: bool(p.get("hmac_eval_ledger_enabled")),
        "RAGE012": lambda p: bool(p.get("golden_dataset_ci_gate_enabled")),
        "RAGE013": lambda p: 0.0 < float(p.get("retrieval_p95_ms", 9999.0)) <= 180.0,
        "RAGE014": lambda p: 1 <= int(p.get("semantic_cache_ttl_hours", 999)) <= 24,
        "RAGE015": lambda p: float(p.get("answer_relevance_score", 0.0)) >= 0.90,
        "RAGE016": lambda p: 10 <= int(p.get("chunk_overlap_pct", 0)) <= 25,
        "RAGE017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("pipeline", "owner", "corpus_tier", "env")
        ),
        "RAGE018": lambda p: 1 <= int(p.get("red_team_eval_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_rag_eval_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Enterprise RAG Evaluation & Hallucination Defense manifest against all 18 RAGE rules."""
    findings = _check_rules(policy)
    errors = [f for f in findings if f[1] == "error"]
    warnings = [f for f in findings if f[1] == "warning"]
    score = max(0, 100 - len(errors) * 8 - len(warnings) * 3)
    return {
        "passed": len(errors) == 0,
        "score": score,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "failed_rule_ids": [f[0] for f in findings],
        "error_rule_ids": [f[0] for f in errors],
        "findings": [
            {"rule_id": r, "severity": s, "name": n, "message": m}
            for r, s, n, m in findings
        ],
    }


def export_rag_eval_sarif(policy: dict[str, Any], uri: str = "rag-eval-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_rag_eval_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-enterprise-rag-eval-auditor",
                        "version": "2.52.0",
                        "rules": [
                            {"id": r, "name": n, "shortDescription": {"text": m}}
                            for r, _, n, m in RULE_CATALOG
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] == "error" else "warning",
                        "message": {"text": f["message"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                    }
                    for f in audit["findings"]
                ],
            }
        ],
    }


RULE_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "RAGE001": lambda p: p.__setitem__("faithfulness_score", 0.71),
    "RAGE002": lambda p: p.__setitem__("citation_precision", 0.74),
    "RAGE003": lambda p: p.__setitem__("context_recall", 0.62),
    "RAGE004": lambda p: p.__setitem__("hallucination_rate_pct", 8.4),
    "RAGE005": lambda p: p.__setitem__("abstention_on_low_confidence", False),
    "RAGE006": lambda p: p.__setitem__("indirect_injection_sanitizer_enabled", False),
    "RAGE007": lambda p: p.__setitem__("tenant_acl_filter_enforced", False),
    "RAGE008": lambda p: p.__setitem__("hybrid_bm25_dense_rerank_enabled", False),
    "RAGE009": lambda p: p.__setitem__("chunk_pii_secret_redaction", False),
    "RAGE010": lambda p: p.__setitem__("chunk_sha256_lineage_required", False),
    "RAGE011": lambda p: p.__setitem__("hmac_eval_ledger_enabled", False),
    "RAGE012": lambda p: p.__setitem__("golden_dataset_ci_gate_enabled", False),
    "RAGE013": lambda p: p.__setitem__("retrieval_p95_ms", 640.0),
    "RAGE014": lambda p: p.__setitem__("semantic_cache_ttl_hours", 168),
    "RAGE015": lambda p: p.__setitem__("answer_relevance_score", 0.68),
    "RAGE016": lambda p: p.__setitem__("chunk_overlap_pct", 0),
    "RAGE017": lambda p: p["tags"].pop("corpus_tier", None),
    "RAGE018": lambda p: p.__setitem__("red_team_eval_sweep_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened Enterprise RAG Eval policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_rag_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
