# Book 396 Companion Lab (Lab #151): RAG vs Fine-Tuning Economics — Enterprise AI TCO, Context Windows & Embedding Drift

Zero-dependency Python 3.11+ engineering lab accompanying **Book 396** (*RAG vs Fine-Tuning Economics: Enterprise AI TCO, Context Windows & Embedding Drift (2027 Edition)*).

## Modules
- `rag_ft_economics_policy_auditor.py` — 18-rule deterministic policy auditor (`RAGECON001`–`RAGECON018`) with OASIS SARIF 2.1.0 output.
- `rag_finetune_tco_drift_engine.py` — `RagVsFineTuneTcoCalculator`, `ContextWindowBudgetOptimizer`, and `EmbeddingDriftMonitorEngine`.
- `ai_tco_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 `AiEconomicsAttestationLedger`, 7-signal `RagDriftMonitor`, and fail-closed `AiEconomicsReleaseGate`.
- `test_rag_ft_economics_suite.py` — **630 deterministic offline unit tests** (stdlib `unittest` only).

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
