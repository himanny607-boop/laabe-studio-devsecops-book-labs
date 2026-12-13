# Book253 Zero-Dependency Python Lab — PostgreSQL & pgvector Production RAG Engineering (2027)

Companion zero-dependency Python 3.11+ laboratory for ***PostgreSQL & pgvector Production RAG Engineering 2027: Hybrid Search, HNSW Tuning & Multi-Tenant Cost Control*** by **Laabe Studio**.

## Modules Included

1. **`pgvector_hnsw_tuner_auditor.py`** — Exact FP32 (`vector`) / FP16 (`halfvec`) / 1-bit (`bit`) HNSW memory footprint modeler, recall/latency parameter tuner + DDL generator, and 16-rule (`PGV001`–`PGV016`) production Postgres RAG auditor with OASIS SARIF 2.1.0 CLI output.
2. **`hybrid_rrf_rag_engine.py`** — Pure-Python reference engine mirroring PostgreSQL `pgvector` + `tsvector` + RRF SQL: L2/Cosine/IP math, 1-bit binary quantization + two-stage rescoring, BM25 lexical search, Reciprocal Rank Fusion with recency decay, overlapping SHA-256 chunker, and offline Recall@K / Precision@K / MRR@K / NDCG@K evaluator.
3. **`multitenant_rls_cost_controller.py`** — Hardened PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` DDL & PgBouncer-safe `set_config(..., true)` generator, tenant-isolated semantic query cache, and 2027 pgvector vs. Dedicated Vector DB TCO & budget circuit breaker.
4. **`test_pgvector_production_rag_suite.py`** — Complete stdlib-only unit test suite (`235` independent tests, zero hardcoded secrets).

## Quick Run (Zero External Dependencies, Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
PYTHONDONTWRITEBYTECODE=1 python3 -B pgvector_hnsw_tuner_auditor.py --list-rules
```

## Production Upgrade Path

Need turnkey PostgreSQL 17 + pgvector 0.8+ Docker/Terraform stacks, production hybrid RRF SQL migrations, PgBouncer + RLS multi-tenant middleware, automated HNSW recall/latency benchmark harnesses, and FinOps dashboards?
- Upgrade to **`LS-156` ($24)** — *PostgreSQL & pgvector Production RAG Engineering Kit* at https://laabe-studio.pages.dev/
