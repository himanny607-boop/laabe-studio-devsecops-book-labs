# Book281 Companion Code Lab — 2027 Local-First Personal Knowledge Engineering: SQLite & Zero-Cloud AI

> **Book:** *2027 Local-First Personal Knowledge Engineering: SQLite & Zero-Cloud AI* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library + Built-in `sqlite3` FTS5 · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `270` Independent Unit Tests (`100% PASS`)
> **Turnkey Upgrades:** **`Product74 ($9)`** & **`HT01 ($79)`** (*2027 DevSecOps & AI Engineering Complete Vault*) -> https://laabe-studio.pages.dev/

## Modules Included

1. **`pke_vault_security_auditor.py`** — 18-rule deterministic static local-first vault auditor (`PKE001`–`PKE018`) inspecting SQLite WAL & `synchronous`, `foreign_keys` + `busy_timeout`, at-rest vault encryption, zero-cloud telemetry/egress blocks, `127.0.0.1` local LLM loopback binding, FTS5 indexing, SHA-256 incremental indexing, plaintext secret hygiene, frontmatter schema enforcement, broken wikilink ratios, 3-2-1 backup restore drills, local context/KV-cache RAM guards, web-clipper quarantine, plugin shell/JS RCE blocks, conflict-safe sync modes, pinned local embeddings, private-vault isolation, and SQLite `integrity_check` + AI edit audit logging. Exports JSON scorecards and OASIS **SARIF 2.1.0**.
2. **`sqlite_fts5_knowledge_graph_engine.py`** — Live Python stdlib `sqlite3` local-first knowledge base with `PRAGMA foreign_keys=ON`, `busy_timeout`, `FTS5` BM25 full-text search, deterministic local hash-vector cosine + Reciprocal Rank Fusion (RRF) hybrid search, private-note visibility isolation, SHA-256 incremental deduplication, `[[wikilink]]` backlink/orphan/dangling-link graph health checks, `PRAGMA integrity_check`, and vector-clock causal sync conflict resolution.
3. **`zero_cloud_ai_vault_engine.py`** — Quantized local LLM (`Q4_K_M`–`FP16`) RAM + KV-cache budget calculator, untrusted web-clipper prompt-injection & BiDi quarantine envelope builder, Markdown plaintext secret scanner, HMAC-SHA256 offline snapshot MAC verifier, 3-2-1 backup compliance evaluator, and 3-year Zero-Cloud vs. SaaS TCO modeler.
4. **`test_pke_localfirst_lab_suite.py`** — `270` zero-dependency `unittest` verification cases covering all 18 rules, SARIF 2.1.0 schema, live SQLite FTS5 + RRF search, graph integrity, vector-clock sync, RAM/KV budgets, clipper quarantine, and 3-2-1 backups.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
