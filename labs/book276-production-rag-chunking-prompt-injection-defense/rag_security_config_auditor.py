#!/usr/bin/env python3
"""
Book276 Companion Lab -- Production RAG Pipeline & Prompt Injection Defense Auditor (RAG001-RAG018).
Zero third-party dependencies (Python 3.11+ stdlib only), deterministic JSON scorecard & OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 12,
    "MEDIUM": 6,
    "LOW": 2,
}

SARIF_LEVELS: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

RULE_CATALOG: dict[str, dict[str, str]] = {
    "RAG001": {
        "title": "Missing tenant/ACL pre-filtering prior to vector similarity search",
        "severity": "CRITICAL",
        "remediation": "Set acl_filter_stage = pre_filter and bind tenant_id/acl_groups at vector index query time.",
    },
    "RAG002": {
        "title": "Chunk size outside optimal retrieval band (150-1200 tokens)",
        "severity": "HIGH",
        "remediation": "Configure recursive/structural chunk_size between 256 and 800 tokens for high recall and precision.",
    },
    "RAG003": {
        "title": "Chunk overlap disabled (0) or excessive (>35% of chunk_size)",
        "severity": "MEDIUM",
        "remediation": "Set chunk_overlap between 10% and 20% of chunk_size to protect boundary facts without index bloat.",
    },
    "RAG004": {
        "title": "Unbounded top_k (>25) or missing context_token_budget cap",
        "severity": "HIGH",
        "remediation": "Cap final context top_k <= 12 after reranking and enforce an explicit context_token_budget <= 8000.",
    },
    "RAG005": {
        "title": "Dense-only retrieval lacks hybrid BM25 lexical fusion (RRF)",
        "severity": "HIGH",
        "remediation": "Enable retrieval_mode = hybrid_rrf combining dense embeddings with BM25 for exact codes/IDs.",
    },
    "RAG006": {
        "title": "High-recall candidate pool (recall_k >= 20) lacks cross-encoder reranker",
        "severity": "MEDIUM",
        "remediation": "Enable reranker_enabled = true to compress 30-50 hybrid candidates down to top 5-8 grounded chunks.",
    },
    "RAG007": {
        "title": "Untrusted retrieved chunks concatenated directly into system prompt without isolation",
        "severity": "CRITICAL",
        "remediation": "Frame retrieved chunks in non-privileged XML/nonce data envelopes and never interpolate into system instructions.",
    },
    "RAG008": {
        "title": "Indirect prompt-injection scanner disabled on ingestion or context assembly",
        "severity": "CRITICAL",
        "remediation": "Enable injection_scanner = true with unicode stripping, role-hijack detection, and quarantine policies.",
    },
    "RAG009": {
        "title": "Unpinned embedding model ('latest') or mismatched query/index vector dimensions",
        "severity": "HIGH",
        "remediation": "Pin an immutable embedding_model version and assert query_dim == index_dim before deployment.",
    },
    "RAG010": {
        "title": "Missing similarity score abstention floor (forces hallucination on zero-hit queries)",
        "severity": "HIGH",
        "remediation": "Configure min_relevance_score >= 0.35 and return calibrated abstention when evidence falls below threshold.",
    },
    "RAG011": {
        "title": "Inline citation & claim-grounding verification disabled",
        "severity": "HIGH",
        "remediation": "Enable require_citations = true and verify every factual claim traces to an allowed retrieved chunk_id.",
    },
    "RAG012": {
        "title": "Agentic RAG allows auto_execute tool calls triggered by retrieved untrusted text",
        "severity": "CRITICAL",
        "remediation": "Set tool_auto_execute = false and require deterministic allowlists + human/policy approval on write tools.",
    },
    "RAG013": {
        "title": "Pre-indexing PII/secret redaction disabled prior to embedding storage",
        "severity": "HIGH",
        "remediation": "Enable pii_redaction = true before chunking/embedding to prevent irreversible PII leakage in vector stores.",
    },
    "RAG014": {
        "title": "Missing document TTL/freshness policy or tombstone deletion sync",
        "severity": "MEDIUM",
        "remediation": "Configure doc_ttl_days and tombstone_sync = true so revoked or stale documents vanish from retrieval.",
    },
    "RAG015": {
        "title": "CI golden evaluation gate disabled or missing Recall@K / Faithfulness floors",
        "severity": "HIGH",
        "remediation": "Enable ci_eval_gate = true with deterministic Recall@5, MRR, and Faithfulness regression floors.",
    },
    "RAG016": {
        "title": "Missing per-tenant token rate limit or query cache (Denial-of-Wallet risk)",
        "severity": "MEDIUM",
        "remediation": "Configure max_tokens_per_minute > 0 and semantic/exact query caching for repeated workload bursts.",
    },
    "RAG017": {
        "title": "Hardcoded LLM or vector database API secret found in RAG configuration",
        "severity": "CRITICAL",
        "remediation": "Inject API keys via KMS/Secret Manager environment references; never store plaintext keys in config.",
    },
    "RAG018": {
        "title": "Forensic retrieval audit logging disabled (missing query_id / doc_ids / ACL trail)",
        "severity": "HIGH",
        "remediation": "Enable audit_telemetry = true recording principal, tenant_id, retrieved doc_ids, and injection scores.",
    },
}


@dataclass(frozen=True)
class RagAuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    source: str
    line: int
    remediation: str


def _find_kv(lines: list[str], key: str) -> tuple[int, str] | None:
    pat = re.compile(rf'^\s*["\']?{re.escape(key)}["\']?\s*[:=]\s*([^#\n,]+)', re.IGNORECASE)
    for idx, ln in enumerate(lines, 1):
        s = ln.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        m = pat.match(ln)
        if m:
            return idx, m.group(1).strip().strip("'\" ")
    return None


def _add(findings: list[RagAuditFinding], rule_id: str, msg: str, source: str, line: int) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        RagAuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            message=msg,
            source=source,
            line=max(1, line),
            remediation=meta["remediation"],
        )
    )


def audit_rag_pipeline_config(
    config_text: str,
    *,
    source_name: str = "rag_pipeline.yaml",
) -> list[RagAuditFinding]:
    """Deterministically audit a production RAG pipeline configuration across RAG001-RAG018."""
    findings: list[RagAuditFinding] = []
    lines = config_text.splitlines()

    # RAG001: ACL pre-filtering
    acl = _find_kv(lines, "acl_filter_stage")
    if acl is not None and acl[1].lower() in ("none", "disabled", "post_filter", "post_generation"):
        _add(findings, "RAG001", f"acl_filter_stage={acl[1]} exposes cross-tenant chunks before/during generation.", source_name, acl[0])

    # RAG002 & RAG003: Chunk size & overlap
    cs = _find_kv(lines, "chunk_size")
    co = _find_kv(lines, "chunk_overlap")
    cs_val: int | None = None
    if cs is not None:
        try:
            cs_val = int(cs[1])
            if cs_val < 150 or cs_val > 1200:
                _add(findings, "RAG002", f"chunk_size={cs_val} tokens falls outside 150-1200 production band.", source_name, cs[0])
        except ValueError:
            pass
    if co is not None:
        try:
            co_val = int(co[1])
            if co_val <= 0 or (cs_val is not None and cs_val > 0 and co_val > int(cs_val * 0.35)):
                _add(findings, "RAG003", f"chunk_overlap={co_val} is either zero or >35% of chunk_size ({cs_val}).", source_name, co[0])
        except ValueError:
            pass

    # RAG004: top_k & context_token_budget
    tk = _find_kv(lines, "top_k")
    cb = _find_kv(lines, "context_token_budget")
    if tk is not None:
        try:
            if int(tk[1]) > 25 or int(tk[1]) <= 0:
                _add(findings, "RAG004", f"top_k={tk[1]} risks context stuffing / lost-in-the-middle degradation.", source_name, tk[0])
        except ValueError:
            pass
    if cb is not None:
        try:
            if int(cb[1]) <= 0 or int(cb[1]) > 16000:
                _add(findings, "RAG004", f"context_token_budget={cb[1]} is unbounded or dangerously high (>16000).", source_name, cb[0])
        except ValueError:
            pass

    # RAG005: Hybrid retrieval
    rm = _find_kv(lines, "retrieval_mode")
    if rm is not None and rm[1].lower() in ("dense_only", "vector_only"):
        _add(findings, "RAG005", f"retrieval_mode={rm[1]} misses exact SKUs, error codes, and proper nouns without BM25 RRF.", source_name, rm[0])

    # RAG006: Reranker for wide recall pools
    rk = _find_kv(lines, "recall_k")
    rr = _find_kv(lines, "reranker_enabled")
    if rk is not None and rr is not None:
        try:
            if int(rk[1]) >= 20 and rr[1].lower() in ("false", "0", "off", "no"):
                _add(findings, "RAG006", f"recall_k={rk[1]} without reranker pushes noisy low-rank chunks into LLM context.", source_name, rr[0])
        except ValueError:
            pass

    # RAG007: Prompt isolation
    pi = _find_kv(lines, "context_isolation")
    if pi is not None and pi[1].lower() in ("raw_concat", "system_inline", "none", "false"):
        _add(findings, "RAG007", f"context_isolation={pi[1]} allows retrieved text to hijack system instructions.", source_name, pi[0])
    for idx, ln in enumerate(lines, 1):
        if re.search(r"system_prompt\s*\+\s*retrieved_context|f[\"'].*\{retrieved_context\}.*system", ln, re.IGNORECASE):
            _add(findings, "RAG007", "Direct string concatenation of retrieved_context into system prompt detected.", source_name, idx)

    # RAG008: Injection scanner
    inj = _find_kv(lines, "injection_scanner")
    if inj is not None and inj[1].lower() in ("false", "0", "off", "disabled"):
        _add(findings, "RAG008", "Indirect prompt-injection scanner is disabled.", source_name, inj[0])

    # RAG009: Embedding model pinning & dimension parity
    em = _find_kv(lines, "embedding_model")
    if em is not None and (em[1].lower().endswith(":latest") or em[1].lower().endswith("-latest") or em[1].lower() == "latest"):
        _add(findings, "RAG009", f"Unpinned embedding_model={em[1]} risks silent vector-space drift.", source_name, em[0])
    qd = _find_kv(lines, "query_dim")
    idim = _find_kv(lines, "index_dim")
    if qd is not None and idim is not None:
        try:
            if int(qd[1]) != int(idim[1]):
                _add(findings, "RAG009", f"Embedding dimension mismatch: query_dim={qd[1]} != index_dim={idim[1]}.", source_name, qd[0])
        except ValueError:
            pass

    # RAG010: Abstention score threshold
    mrs = _find_kv(lines, "min_relevance_score")
    if mrs is not None:
        try:
            if float(mrs[1]) <= 0.0:
                _add(findings, "RAG010", f"min_relevance_score={mrs[1]} disables abstention on irrelevant retrievals.", source_name, mrs[0])
        except ValueError:
            pass

    # RAG011: Inline citations
    rc = _find_kv(lines, "require_citations")
    if rc is not None and rc[1].lower() in ("false", "0", "off", "no"):
        _add(findings, "RAG011", "require_citations=false disables verifiable claim-to-chunk grounding.", source_name, rc[0])

    # RAG012: Agentic auto_execute
    tae = _find_kv(lines, "tool_auto_execute")
    if tae is not None and tae[1].lower() in ("true", "1", "on", "yes"):
        _add(findings, "RAG012", "tool_auto_execute=true enables indirect prompt injection to trigger write/exfil tools.", source_name, tae[0])

    # RAG013: PII redaction
    pii = _find_kv(lines, "pii_redaction")
    if pii is not None and pii[1].lower() in ("false", "0", "off", "no"):
        _add(findings, "RAG013", "pii_redaction=false allows raw secrets/PII to be embedded into vector indexes.", source_name, pii[0])

    # RAG014: Freshness / tombstones
    ts = _find_kv(lines, "tombstone_sync")
    if ts is not None and ts[1].lower() in ("false", "0", "off", "no"):
        _add(findings, "RAG014", "tombstone_sync=false serves deleted or revoked documents from stale vectors.", source_name, ts[0])

    # RAG015: CI Eval gate
    ceg = _find_kv(lines, "ci_eval_gate")
    if ceg is not None and ceg[1].lower() in ("false", "0", "off", "no"):
        _add(findings, "RAG015", "ci_eval_gate=false ships prompt/chunker changes without Recall@K/Faithfulness verification.", source_name, ceg[0])

    # RAG016: Rate limits / FinOps
    mtpm = _find_kv(lines, "max_tokens_per_minute")
    if mtpm is not None:
        try:
            if int(mtpm[1]) <= 0:
                _add(findings, "RAG016", "max_tokens_per_minute=0 exposes RAG endpoints to Denial-of-Wallet attacks.", source_name, mtpm[0])
        except ValueError:
            pass

    # RAG017: Hardcoded API secrets
    secret_pat = re.compile(
        r"(?:sk-[A-Za-z0-9_\-]{16,}|pcsk_[A-Za-z0-9_\-]{12,}|(?:openai|anthropic|qdrant|pinecone|cohere)_api_key\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}['\"]?)",
        re.IGNORECASE,
    )
    for idx, ln in enumerate(lines, 1):
        s = ln.strip()
        if s.startswith("#") or "${" in s or "ENV:" in s.upper():
            continue
        if secret_pat.search(s):
            _add(findings, "RAG017", "Hardcoded LLM or vector-store API key detected in RAG configuration.", source_name, idx)

    # RAG018: Audit telemetry
    at = _find_kv(lines, "audit_telemetry")
    if at is not None and at[1].lower() in ("false", "0", "off", "no"):
        _add(findings, "RAG018", "audit_telemetry=false leaves blind spots for prompt-injection and ACL forensics.", source_name, at[0])

    return findings


def compute_rag_readiness_score(findings: list[RagAuditFinding]) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(f.severity, 2)
    score = max(0, 100 - penalty)
    if counts["CRITICAL"] > 0 or score < 60:
        grade = "F"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    else:
        grade = "D"
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": counts,
        "release_blocked": counts["CRITICAL"] > 0 or counts["HIGH"] > 0,
    }


def export_sarif_210(findings: list[RagAuditFinding], tool_name: str = "LaabeRAGSecurityAuditor") -> dict[str, Any]:
    rules = [
        {
            "id": rid,
            "name": rid,
            "shortDescription": {"text": RULE_CATALOG[rid]["title"]},
            "help": {"text": RULE_CATALOG[rid]["remediation"]},
            "properties": {"severity": RULE_CATALOG[rid]["severity"]},
        }
        for rid in sorted(RULE_CATALOG.keys())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVELS.get(f.severity, "warning"),
            "message": {"text": f"{f.message} Remediation: {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.source},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": "2027.1.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Production RAG Security & Eval Config Auditor (RAG001-RAG018)")
    parser.add_argument("target", help="Path to RAG YAML/JSON/INI config")
    parser.add_argument("--format", choices=("json", "sarif"), default="json")
    args = parser.parse_args(argv)
    text = Path(args.target).read_text(encoding="utf-8")
    findings = audit_rag_pipeline_config(text, source_name=Path(args.target).name)
    if args.format == "sarif":
        print(json.dumps(export_sarif_210(findings), indent=2))
    else:
        print(json.dumps({"scorecard": compute_rag_readiness_score(findings), "findings": [asdict(f) for f in findings]}, indent=2))
    return 1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
