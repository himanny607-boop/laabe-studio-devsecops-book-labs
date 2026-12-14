# Book 359 Companion Lab (Lab #132) — Production RAG & Vector Database Engineering

Zero-dependency Python 3.11+ companion engineering lab for **Book 359**:
*Production RAG & Vector Database Engineering: Defeating Hallucinations, Latency & Cost (2027 Edition)*.

## Modules
- `rag_pipeline_policy_auditor.py` — 18 deterministic RAG & VectorDB rules (`RAGP001`–`RAGP018`) with OASIS SARIF 2.1.0 export.
- `vector_retrieval_and_economics_engine.py` — HNSW/IVF-PQ index sizing & recall/p95-latency estimator, Hybrid BM25+Dense RRF & faithfulness hallucination scorer, and int8/binary/Matryoshka quantization TCO calculator.
- `rag_attestation_ledger_and_gate.py` — Append-only HMAC-SHA256 RAG grounding ledger, raw secret/PII leak blocker, 7-signal runtime RAG drift/hallucination breaker, and CI/CD release gate.
- `test_production_rag_vectordb_suite.py` — 565+ offline unit tests (MIT License, pure stdlib).

## Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
