# Book276 Companion Code Lab — 2027 Production RAG Systems: Chunking, Evaluation & Prompt Injection Defense

> **Book:** *2027 Production RAG Systems: Chunking, Evaluation & Prompt Injection Defense* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `265` Independent Unit Tests (`100% PASS`)
> **Turnkey Pro Upgrade:** **`LS-174 ($29)`** — *Production RAG Systems, Evaluation & Prompt Injection Defense Pro Kit* -> https://laabe-studio.pages.dev/

## Modules Included

1. **`rag_security_config_auditor.py`** — 18-rule deterministic static auditor (`RAG001`–`RAG018`) inspecting RAG pipeline configs for missing tenant/ACL pre-filtering, bad chunk sizing/overlap, unbounded `top_k`/token budgets, dense-only retrieval, missing rerankers, raw system-prompt concatenation, disabled prompt-injection scanning, unpinned embeddings/dimension mismatches, missing abstention floors, disabled citations, unsafe agentic `tool_auto_execute`, missing PII redaction, missing tombstone sync, missing CI eval gates, Denial-of-Wallet rate limits, hardcoded API keys, and disabled forensic telemetry. Exports JSON scorecards and OASIS **SARIF 2.1.0**.
2. **`rag_chunking_and_eval_engine.py`** — Structure-aware Markdown chunker with heading preservation & overlap bounds, strict tenant/ACL pre-filtered hybrid BM25 + dense cosine Reciprocal Rank Fusion (RRF) retriever, and offline RAG evaluation suite (`Recall@K`, `Precision@K`, `MRR`, `NDCG@K`, claim-citation `Faithfulness`, and CI regression gate).
3. **`rag_prompt_injection_defense_engine.py`** — Multi-signature indirect prompt-injection detector & zero-width/bidi Unicode sanitizer, nonce-tagged XML data envelope assembler, post-generation canary/secret/markdown-exfil output firewall, calibrated abstention gate, and RAG unit-economics FinOps calculator.
4. **`test_rag_systems_lab_suite.py`** — 265 zero-dependency `unittest` verification cases covering all 18 rules, SARIF 2.1.0 schema, chunking, ACL-isolated hybrid RRF, IR/faithfulness metrics, injection quarantine, and FinOps math.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
