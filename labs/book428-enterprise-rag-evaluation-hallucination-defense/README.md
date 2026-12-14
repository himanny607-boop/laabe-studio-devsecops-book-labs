# Book 428 Companion Lab (#167): Enterprise RAG Evaluation & Hallucination Defense Engineering

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Enterprise RAG Evaluation & Hallucination Defense Engineering Playbook* (`Book428`).

## Modules
- `rag_eval_policy_auditor.py` — 18-rule Enterprise RAG Evaluation & Hallucination Defense static auditor (`RAGE001`–`RAGE018`) + OASIS SARIF 2.1.0 exporter.
- `rag_groundedness_citation_engine.py` — `CitationAndFaithfulnessScorer`, `RetrievalRecallAndRerankEvaluator`, and `HallucinationRiskBudgetCalculator`.
- `rag_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 RAG eval ledger, retrieved-chunk secret/PII guard, 7-signal RAG drift monitor, and fail-closed release gate.
- `test_rag_eval_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
