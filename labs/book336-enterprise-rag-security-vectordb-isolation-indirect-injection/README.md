# Book 336 Companion Lab (Lab #121) -- 2027 Enterprise RAG Security, VectorDB Isolation & Indirect Injection Defense

Zero-dependency Python 3.11+ MIT-licensed security engineering lab accompanying **Book 336** (*2027 Enterprise RAG Security, VectorDB Isolation & Indirect Injection Defense*) and commercial pro kit **`LS-217 ($24)`**.

## Modules Included

1. **`rag_security_vectordb_auditor.py`** -- 18 deterministic audit rules (`RAG001`-`RAG018`) covering pre-ANN hard tenant isolation, chunk-level ACL & clearance enforcement, multi-layer indirect prompt injection sanitization, nonce-scoped passive data delimiters, SHA-256 ingestion provenance & poisoning quarantine, tenant-scoped KMS vector privacy & PII redaction, top-k / cosine similarity floor / token budget ceilings, hybrid dense+BM25+reranker ACL filter parity, `(tenant_id, acl_hash, index_version)` semantic cache partitioning, grounded citation verification, output DLP & markdown image exfiltration firewall, agentic RAG tool-approval guards, `<=24h` cascading tombstone deletion SLA, embedding model SHA-256 pinning, sandboxed parser decompression/macro limits, per-tenant vector QPS & `efSearch` DoS caps, zero-leakage telemetry, and tamper-evident HMAC-SHA256 audit ledger verification with native **OASIS SARIF 2.1.0** export.
2. **`vectordb_isolation_and_injection_engine.py`** -- Pure stdlib `TenantIsolatedVectorStore` (pre-ANN tenant+ACL+clearance dense and hybrid search, cascading document tombstones, embedding-space digest lock), `IndirectInjectionDetector` (instruction override, role-tag breakout, zero-width obfuscation, base64-smuggled injection, markdown image exfiltration, nonce XML data fences), and `TenantScopedSemanticCache`.
3. **`rag_dlp_grounding_and_audit_ledger.py`** -- Pure stdlib `OutputDlpAndCitationVerifier` (SSN/AWS/API-key/PAN/markdown-exfil blocking & authorized `[chunk:id]` citation validation), `IngestionProvenanceGate`, and tamper-evident HMAC-SHA256 `RagSecurityAuditLedger`.
4. **`test_enterprise_rag_security_lab_suite.py`** -- **470 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-217 ($24)`** (*Enterprise RAG Security, VectorDB Isolation & Indirect Injection Defense Kit*) at https://laabe-studio.pages.dev/ for extended production CLI rule packs, pgvector/Qdrant/Pinecone CI admission starters, an interactive offline HTML workbench, and multi-seat commercial licensing.
