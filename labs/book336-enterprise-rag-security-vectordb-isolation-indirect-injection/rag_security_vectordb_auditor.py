#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Enterprise RAG Security, VectorDB Isolation & Indirect Injection Defense Auditor (Lab #121 / Book 336 / LS-217)
18 Deterministic Rules (RAG001-RAG018) + Native OASIS SARIF 2.1.0 Export.
Pure Python 3.11+ standard library only. Zero third-party dependencies, zero network calls.
"""
from __future__ import annotations

import argparse
import copy
import json
from typing import Any, Dict, List

from rag_dlp_grounding_and_audit_ledger import OutputDlpAndCitationVerifier

TOOL_NAME = "Laabe Studio Enterprise RAG Security & VectorDB Isolation Auditor"
TOOL_VERSION = "2.29.0"

RULES_CATALOG: Dict[str, Dict[str, Any]] = {
    "RAG001": {
        "name": "PreAnnHardTenantIsolation",
        "severity": "CRITICAL",
        "weight": 12,
        "cwe": "CWE-284",
        "summary": "Vector DB must enforce pre-ANN hard tenant isolation (collection-per-tenant or pre-filter pushdown).",
        "remediation": "Push verified tenant_id filter before ANN top-k graph traversal; ban post-retrieval tenant filtering.",
    },
    "RAG002": {
        "name": "ChunkLevelAclAndClearanceEnforcement",
        "severity": "CRITICAL",
        "weight": 10,
        "cwe": "CWE-863",
        "summary": "Every indexed chunk must inherit explicit ACL principals and clearance tier evaluated pre-generation.",
        "remediation": "Attach explicit acl_principals and clearance_tier to all chunks and forbid orphaned public defaults.",
    },
    "RAG003": {
        "name": "IndirectPromptInjectionSanitization",
        "severity": "CRITICAL",
        "weight": 10,
        "cwe": "CWE-74",
        "summary": "Ingestion and retrieval boundaries must scan for indirect prompt injections, role tags, and obfuscation.",
        "remediation": "Run multi-layer injection scanning at both ingestion and retrieval with quarantine threshold <= 35.",
    },
    "RAG004": {
        "name": "NonceScopedDataDelimiterIsolation",
        "severity": "CRITICAL",
        "weight": 9,
        "cwe": "CWE-1426",
        "summary": "Retrieved chunks must be wrapped in nonce-scoped passive data delimiters, never merged into system prompts.",
        "remediation": "Isolate retrieved context inside randomized nonce XML fences separate from immutable system instructions.",
    },
    "RAG005": {
        "name": "IngestionProvenanceAndPoisoningDefense",
        "severity": "HIGH",
        "weight": 8,
        "cwe": "CWE-345",
        "summary": "Ingestion pipelines must verify SHA-256 document provenance, connector allowlists, and quarantine anomalies.",
        "remediation": "Enforce trusted connector allowlists, SHA-256 content hashes, and pre-index quarantine review.",
    },
    "RAG006": {
        "name": "VectorPrivacyAndMetadataPiiRedaction",
        "severity": "HIGH",
        "weight": 8,
        "cwe": "CWE-359",
        "summary": "Vector metadata must redact raw PII/secrets and encrypt tenant vectors with tenant-scoped keys.",
        "remediation": "Scrub PII/secrets before embedding and enforce tenant-scoped KMS encryption for vector storage.",
    },
    "RAG007": {
        "name": "TopKSimilarityFloorAndContextBudget",
        "severity": "MEDIUM",
        "weight": 6,
        "cwe": "CWE-400",
        "summary": "Retrieval must cap top_k <= 20, similarity floor >= 0.25, and total context <= 16,000 tokens.",
        "remediation": "Enforce top_k <= 20, min_cosine_similarity >= 0.25, and context_token_budget <= 16000.",
    },
    "RAG008": {
        "name": "HybridBm25AndRerankerFilterParity",
        "severity": "CRITICAL",
        "weight": 9,
        "cwe": "CWE-285",
        "summary": "Hybrid dense vector, sparse BM25, and cross-encoder reranker pipelines must enforce identical tenant+ACL filters.",
        "remediation": "Unify tenant_id and ACL predicate pushdown across dense ANN, sparse BM25, and reranker stages.",
    },
    "RAG009": {
        "name": "TenantAndAclScopedSemanticCache",
        "severity": "CRITICAL",
        "weight": 9,
        "cwe": "CWE-524",
        "summary": "Semantic response caches must key on (tenant_id, acl_hash, index_version); global shared cache forbidden.",
        "remediation": "Partition semantic/embedding cache keys by tenant_id, principal ACL hash, and index version.",
    },
    "RAG010": {
        "name": "GroundedCitationVerificationGate",
        "severity": "HIGH",
        "weight": 7,
        "cwe": "CWE-754",
        "summary": "Generated responses must enforce inline chunk citations verified against authorized retrieved chunk IDs.",
        "remediation": "Verify all [chunk:id] citations against the session's authorized retrieval set prior to delivery.",
    },
    "RAG011": {
        "name": "OutputDlpAndMarkdownExfilFirewall",
        "severity": "CRITICAL",
        "weight": 10,
        "cwe": "CWE-200",
        "summary": "Output DLP must block SSN/PAN/API keys and markdown image/link URL secret exfiltration.",
        "remediation": "Enable deterministic output DLP regex+policy firewall blocking PII, credentials, and external image exfil.",
    },
    "RAG012": {
        "name": "AgenticRagToolEgressApprovalGuard",
        "severity": "CRITICAL",
        "weight": 9,
        "cwe": "CWE-862",
        "summary": "Untrusted retrieved text must never directly trigger privileged write/delete/HTTP tools without policy approval.",
        "remediation": "Require explicit tool allowlists and human/policy approval before any mutating or egress tool execution.",
    },
    "RAG013": {
        "name": "VectorTombstoneAndDeletionSla",
        "severity": "HIGH",
        "weight": 7,
        "cwe": "CWE-459",
        "summary": "Deleted or revoked source documents must purge across vector, BM25, and cache stores within <= 24h.",
        "remediation": "Automate cascading tombstone deletion across primary, vector, BM25, and semantic cache stores (<=24h SLA).",
    },
    "RAG014": {
        "name": "EmbeddingModelAndIndexVersionPinning",
        "severity": "MEDIUM",
        "weight": 5,
        "cwe": "CWE-494",
        "summary": "Embedding model SHA-256 digest and index schema version must be pinned to prevent mixed-space corruption.",
        "remediation": "Pin immutable embedding_model_digest (64-hex SHA-256) and index_schema_version in retrieval config.",
    },
    "RAG015": {
        "name": "SandboxedDocumentParserSafetyLimits",
        "severity": "HIGH",
        "weight": 7,
        "cwe": "CWE-409",
        "summary": "Document parsers must run sandboxed with max_file_mb <= 25, decompression ratio <= 20, and macros stripped.",
        "remediation": "Isolate PDF/DOCX/XML parsers in non-root sandboxes with XXE disabled, macro stripping, and bomb caps.",
    },
    "RAG016": {
        "name": "MultiTenantVectorQueryRateAndEfCaps",
        "severity": "MEDIUM",
        "weight": 6,
        "cwe": "CWE-770",
        "summary": "Vector retrieval must enforce per-tenant QPS quotas and HNSW efSearch <= 256 to stop retrieval DoS.",
        "remediation": "Configure per-tenant vector QPS limits, query timeouts <= 2000ms, and efSearch <= 256.",
    },
    "RAG017": {
        "name": "ZeroLeakageRagObservabilityHygiene",
        "severity": "HIGH",
        "weight": 7,
        "cwe": "CWE-532",
        "summary": "RAG logs must record hashed tenant/principal IDs and chunk IDs with zero raw prompt, chunk text, or PII.",
        "remediation": "Emit hashed identifiers and injection/ACL counters while stripping raw user prompts and chunk bodies.",
    },
    "RAG018": {
        "name": "TamperEvidentRagSecurityAuditLedger",
        "severity": "MEDIUM",
        "weight": 5,
        "cwe": "CWE-778",
        "summary": "RAG retrieval, injection blocks, and DLP decisions must archive to a verified HMAC-SHA256 audit ledger.",
        "remediation": "Enable HMAC-SHA256 hash-chained RAG security ledger and verify chain integrity continuously.",
    },
}


def build_hardened_rag_bundle() -> Dict[str, Any]:
    return {
        "platform_name": "enterprise-rag-prod-us",
        "vector_db": {
            "isolation_mode": "pre_ann_filter_pushdown",
            "post_retrieval_tenant_filter": False,
            "tenant_scoped_kms_encryption": True,
            "metadata_pii_redacted": True,
            "embedding_model_digest": "a" * 64,
            "index_schema_version": "v2.4.0",
            "hnsw_ef_search": 128,
            "per_tenant_qps_limit": 50,
            "query_timeout_ms": 1200,
        },
        "acl": {
            "chunk_acl_enforced": True,
            "allow_orphaned_public_chunks": False,
            "clearance_hierarchy_enforced": True,
        },
        "injection_defense": {
            "ingestion_scanner_enabled": True,
            "retrieval_scanner_enabled": True,
            "risk_block_threshold": 35,
            "nonce_data_fences": True,
            "concat_chunks_into_system_prompt": False,
        },
        "ingestion": {
            "sha256_provenance_verified": True,
            "trusted_connectors_only": True,
            "quarantine_enabled": True,
            "parser_sandboxed": True,
            "max_file_mb": 20,
            "max_decompression_ratio": 15.0,
            "strip_macros_and_xxe": True,
        },
        "retrieval": {
            "top_k": 8,
            "min_cosine_similarity": 0.32,
            "context_token_budget": 8000,
            "hybrid_bm25_filter_parity": True,
            "reranker_acl_parity": True,
        },
        "semantic_cache": {
            "enabled": True,
            "global_shared_cache": False,
            "key_includes_tenant": True,
            "key_includes_acl_hash": True,
            "key_includes_index_version": True,
        },
        "generation_controls": {
            "citation_verification_enabled": True,
            "output_dlp_enabled": True,
            "block_markdown_image_exfil": True,
            "agentic_tool_approval_required": True,
            "allow_untrusted_text_direct_tool_exec": False,
        },
        "lifecycle": {
            "tombstone_purge_sla_hours": 4,
            "cascades_to_bm25_and_cache": True,
        },
        "telemetry": {
            "hash_tenant_and_principal": True,
            "log_raw_prompts_or_chunks": False,
            "sample_log_line": '{"tenant_hash":"9f86d081","chunk_ids":["c1","c2"],"injection_score":0,"acl_denied":0}',
        },
        "audit_ledger": {
            "enabled": True,
            "hmac_sha256_chained": True,
            "chain_verified": True,
        },
    }


def build_vulnerable_rag_bundle() -> Dict[str, Any]:
    b = copy.deepcopy(build_hardened_rag_bundle())
    b["vector_db"]["isolation_mode"] = "shared_unfiltered"
    b["vector_db"]["post_retrieval_tenant_filter"] = True
    b["vector_db"]["tenant_scoped_kms_encryption"] = False
    b["vector_db"]["metadata_pii_redacted"] = False
    b["vector_db"]["embedding_model_digest"] = "latest"
    b["vector_db"]["index_schema_version"] = ""
    b["vector_db"]["hnsw_ef_search"] = 1024
    b["vector_db"]["per_tenant_qps_limit"] = 0
    b["vector_db"]["query_timeout_ms"] = 15000
    b["acl"]["chunk_acl_enforced"] = False
    b["acl"]["allow_orphaned_public_chunks"] = True
    b["acl"]["clearance_hierarchy_enforced"] = False
    b["injection_defense"]["ingestion_scanner_enabled"] = False
    b["injection_defense"]["retrieval_scanner_enabled"] = False
    b["injection_defense"]["risk_block_threshold"] = 90
    b["injection_defense"]["nonce_data_fences"] = False
    b["injection_defense"]["concat_chunks_into_system_prompt"] = True
    b["ingestion"]["sha256_provenance_verified"] = False
    b["ingestion"]["trusted_connectors_only"] = False
    b["ingestion"]["quarantine_enabled"] = False
    b["ingestion"]["parser_sandboxed"] = False
    b["ingestion"]["max_file_mb"] = 500
    b["ingestion"]["max_decompression_ratio"] = 200.0
    b["ingestion"]["strip_macros_and_xxe"] = False
    b["retrieval"]["top_k"] = 100
    b["retrieval"]["min_cosine_similarity"] = 0.0
    b["retrieval"]["context_token_budget"] = 128000
    b["retrieval"]["hybrid_bm25_filter_parity"] = False
    b["retrieval"]["reranker_acl_parity"] = False
    b["semantic_cache"]["global_shared_cache"] = True
    b["semantic_cache"]["key_includes_tenant"] = False
    b["semantic_cache"]["key_includes_acl_hash"] = False
    b["generation_controls"]["citation_verification_enabled"] = False
    b["generation_controls"]["output_dlp_enabled"] = False
    b["generation_controls"]["block_markdown_image_exfil"] = False
    b["generation_controls"]["agentic_tool_approval_required"] = False
    b["generation_controls"]["allow_untrusted_text_direct_tool_exec"] = True
    b["lifecycle"]["tombstone_purge_sla_hours"] = 168
    b["lifecycle"]["cascades_to_bm25_and_cache"] = False
    b["telemetry"]["hash_tenant_and_principal"] = False
    b["telemetry"]["log_raw_prompts_or_chunks"] = True
    b["telemetry"]["sample_log_line"] = "user_ssn=123-45-6789 aws=AKIAIOSFODNN7EXAMPLE"
    b["audit_ledger"]["enabled"] = False
    b["audit_ledger"]["hmac_sha256_chained"] = False
    b["audit_ledger"]["chain_verified"] = False
    return b


def _is_sha256_hex(val: str) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val)


def audit_rag_security_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    dlp = OutputDlpAndCitationVerifier()

    def add_finding(rule_id: str, resource: str, message: str) -> None:
        meta = RULES_CATALOG[rule_id]
        findings.append({
            "rule_id": rule_id,
            "name": meta["name"],
            "severity": meta["severity"],
            "cwe": meta["cwe"],
            "resource": resource,
            "message": message,
            "remediation": meta["remediation"],
        })

    plat = str(bundle.get("platform_name", "unnamed-rag"))
    vdb = bundle.get("vector_db", {})
    acl = bundle.get("acl", {})
    inj = bundle.get("injection_defense", {})
    ing = bundle.get("ingestion", {})
    ret = bundle.get("retrieval", {})
    cache = bundle.get("semantic_cache", {})
    gen = bundle.get("generation_controls", {})
    life = bundle.get("lifecycle", {})
    tel = bundle.get("telemetry", {})
    led = bundle.get("audit_ledger", {})

    # RAG001
    if str(vdb.get("isolation_mode", "")) not in ("pre_ann_filter_pushdown", "collection_per_tenant") or bool(vdb.get("post_retrieval_tenant_filter", False)):
        add_finding("RAG001", f"vectordb/{plat}", "Vector DB lacks pre-ANN tenant isolation or relies on leaky post-retrieval filtering.")

    # RAG002
    if not bool(acl.get("chunk_acl_enforced", False)) or bool(acl.get("allow_orphaned_public_chunks", False)) or not bool(acl.get("clearance_hierarchy_enforced", False)):
        add_finding("RAG002", f"acl/{plat}", "Chunk-level ACL or clearance enforcement incomplete or allows orphaned public chunks.")

    # RAG003
    if not bool(inj.get("ingestion_scanner_enabled", False)) or not bool(inj.get("retrieval_scanner_enabled", False)) or int(inj.get("risk_block_threshold", 100)) > 45:
        add_finding("RAG003", f"injection/{plat}", "Indirect prompt injection scanning missing or block threshold > 45.")

    # RAG004
    if not bool(inj.get("nonce_data_fences", False)) or bool(inj.get("concat_chunks_into_system_prompt", False)):
        add_finding("RAG004", f"prompt/{plat}", "Retrieved chunks lack nonce-scoped passive data fences or concatenate into system prompt.")

    # RAG005
    if not (bool(ing.get("sha256_provenance_verified", False)) and bool(ing.get("trusted_connectors_only", False)) and bool(ing.get("quarantine_enabled", False))):
        add_finding("RAG005", f"ingestion/{plat}", "Ingestion pipeline lacks SHA-256 provenance, connector allowlists, or poisoning quarantine.")

    # RAG006
    if not (bool(vdb.get("tenant_scoped_kms_encryption", False)) and bool(vdb.get("metadata_pii_redacted", False))):
        add_finding("RAG006", f"vectordb/{plat}/privacy", "Vector storage lacks tenant-scoped KMS encryption or metadata PII redaction.")

    # RAG007
    tk = int(ret.get("top_k", 0))
    ms = float(ret.get("min_cosine_similarity", 0.0))
    tb = int(ret.get("context_token_budget", 0))
    if tk <= 0 or tk > 20 or ms < 0.25 or tb <= 0 or tb > 16000:
        add_finding("RAG007", f"retrieval/{plat}", f"Retrieval bounds violated: top_k={tk}, min_sim={ms}, budget={tb}.")

    # RAG008
    if not (bool(ret.get("hybrid_bm25_filter_parity", False)) and bool(ret.get("reranker_acl_parity", False))):
        add_finding("RAG008", f"retrieval/{plat}/hybrid", "Hybrid BM25 or reranker lacks tenant+ACL filter parity with dense vector index.")

    # RAG009
    if bool(cache.get("enabled", True)):
        if (
            bool(cache.get("global_shared_cache", False))
            or not bool(cache.get("key_includes_tenant", False))
            or not bool(cache.get("key_includes_acl_hash", False))
            or not bool(cache.get("key_includes_index_version", False))
        ):
            add_finding("RAG009", f"cache/{plat}", "Semantic cache risks cross-tenant leakage; must key on (tenant_id, acl_hash, index_version).")

    # RAG010
    if not bool(gen.get("citation_verification_enabled", False)):
        add_finding("RAG010", f"generation/{plat}/citations", "Grounded chunk citation verification gate is disabled.")

    # RAG011
    if not (bool(gen.get("output_dlp_enabled", False)) and bool(gen.get("block_markdown_image_exfil", False))):
        add_finding("RAG011", f"generation/{plat}/dlp", "Output DLP or markdown image exfiltration firewall is disabled.")

    # RAG012
    if not bool(gen.get("agentic_tool_approval_required", False)) or bool(gen.get("allow_untrusted_text_direct_tool_exec", False)):
        add_finding("RAG012", f"agent/{plat}/tools", "Agentic RAG allows untrusted retrieved text to invoke privileged tools without approval.")

    # RAG013
    sla_h = int(life.get("tombstone_purge_sla_hours", 999))
    if sla_h <= 0 or sla_h > 24 or not bool(life.get("cascades_to_bm25_and_cache", False)):
        add_finding("RAG013", f"lifecycle/{plat}/tombstone", f"Tombstone purge SLA {sla_h}h > 24h or fails to cascade to BM25 and cache.")

    # RAG014
    if not _is_sha256_hex(str(vdb.get("embedding_model_digest", ""))) or not str(vdb.get("index_schema_version", "")).strip():
        add_finding("RAG014", f"vectordb/{plat}/pinning", "Embedding model SHA-256 digest or index schema version is unpinned.")

    # RAG015
    if (
        not bool(ing.get("parser_sandboxed", False))
        or int(ing.get("max_file_mb", 999)) > 25
        or float(ing.get("max_decompression_ratio", 999.0)) > 20.0
        or not bool(ing.get("strip_macros_and_xxe", False))
    ):
        add_finding("RAG015", f"ingestion/{plat}/parser", "Document parser lacks sandboxing, file/decompression ceilings, or macro/XXE stripping.")

    # RAG016
    qps = int(vdb.get("per_tenant_qps_limit", 0))
    ef = int(vdb.get("hnsw_ef_search", 9999))
    to_ms = int(vdb.get("query_timeout_ms", 99999))
    if qps <= 0 or ef <= 0 or ef > 256 or to_ms <= 0 or to_ms > 2000:
        add_finding("RAG016", f"vectordb/{plat}/dos", f"Vector DoS limits violated: qps={qps}, efSearch={ef}, timeout={to_ms}ms.")

    # RAG017
    sample_log = str(tel.get("sample_log_line", ""))
    if (
        not bool(tel.get("hash_tenant_and_principal", False))
        or bool(tel.get("log_raw_prompts_or_chunks", False))
        or dlp.scan_output_dlp(sample_log)["blocked"]
    ):
        add_finding("RAG017", f"telemetry/{plat}", "RAG observability logs unhashed identifiers, raw prompts/chunks, or leaked PII/secrets.")

    # RAG018
    if not (bool(led.get("enabled", False)) and bool(led.get("hmac_sha256_chained", False)) and bool(led.get("chain_verified", False))):
        add_finding("RAG018", f"ledger/{plat}", "Tamper-evident HMAC-SHA256 RAG security audit ledger is disabled or unverified.")

    triggered_rules = sorted({f["rule_id"] for f in findings})
    penalty = sum(RULES_CATALOG[rid]["weight"] for rid in triggered_rules)
    score = max(0, 100 - penalty)
    decision = "PASS" if len(findings) == 0 else "FAIL"
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "platform_name": plat,
        "rules_evaluated": len(RULES_CATALOG),
        "triggered_rules": triggered_rules,
        "finding_count": len(findings),
        "score": score,
        "decision": decision,
        "findings": findings,
    }


def export_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules_arr = []
    for rid in sorted(RULES_CATALOG.keys()):
        meta = RULES_CATALOG[rid]
        rules_arr.append({
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["summary"]},
            "help": {"text": meta["remediation"]},
            "properties": {"severity": meta["severity"], "cwe": meta["cwe"], "tags": ["security", "rag", "vectordb", meta["cwe"]]},
        })
    results_arr = []
    for f in report.get("findings", []):
        results_arr.append({
            "ruleId": f["rule_id"],
            "level": sev_map.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["resource"]},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "properties": {"cwe": f["cwe"], "remediation": f["remediation"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=TOOL_NAME)
    parser.add_argument("--demo-hardened", action="store_true")
    parser.add_argument("--demo-vulnerable", action="store_true")
    parser.add_argument("--input", type=str)
    parser.add_argument("--format", choices=("summary", "json", "sarif"), default="summary")
    args = parser.parse_args(argv)

    if args.input:
        with open(args.input, "r", encoding="utf-8") as fh:
            bundle = json.load(fh)
    elif args.demo_vulnerable:
        bundle = build_vulnerable_rag_bundle()
    else:
        bundle = build_hardened_rag_bundle()

    report = audit_rag_security_bundle(bundle)
    if args.format == "sarif":
        print(json.dumps(export_sarif(report), indent=2))
    elif args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(f"{TOOL_NAME} v{TOOL_VERSION} | platform={report['platform_name']} | decision={report['decision']} | score={report['score']}/100 | findings={report['finding_count']}")
        for f in report["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']} ({f['cwe']}) {f['resource']}: {f['message']}")
    return 0 if report["decision"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
